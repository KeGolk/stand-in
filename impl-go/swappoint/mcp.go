package swappoint

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const mcpVersion = "2026-07-28"
const mcpLegacy = "2025-06-18"
const mcpPrefix = "io.modelcontextprotocol/"

var mcpVersions = []byte(`["` + mcpVersion + `","` + mcpLegacy + `"]`)
var mcpInfo = []byte(`{"name":"standin-go","version":"1.0.2"}`)
var mcpDate = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

var mcpOut = struct {
	sync.Mutex
	w *bufio.Writer
}{w: bufio.NewWriter(os.Stdout)}

func mcpSend(b []byte) {
	mcpOut.Lock()
	mcpOut.w.Write(b)
	mcpOut.w.WriteByte('\n')
	mcpOut.w.Flush()
	mcpOut.Unlock()
}

func rpcResult(id json.RawMessage, result []byte) {
	mcpSend(newObj().str("jsonrpc", "2.0").raw("id", id).raw("result", result).bytes())
}

func rpcError(id json.RawMessage, code int64, msg string) {
	mcpSend(newObj().str("jsonrpc", "2.0").raw("id", id).raw("error", newObj().num("code", code).str("message", msg).bytes()).bytes())
}

var toolsJSON = []byte(`[` +
	`{"name":"list_keys","description":"List the keys this swap point can use for you, as handles and policies. No tool takes or returns a value.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},` +
	`{"name":"http_request","description":"Send an HTTPS request with a key put in its site by the swap point. The response comes back scrubbed.","inputSchema":{"type":"object","properties":{` +
	`"key":{"type":"string","description":"the key name"},` +
	`"url":{"type":"string","description":"https://host/path?query"},` +
	`"method":{"type":"string","description":"HTTP method, default GET"},` +
	`"headers":{"type":"object","additionalProperties":{"type":"string"}},` +
	`"body":{"type":"string"},` +
	`"reason":{"type":"string","description":"why, shown to the user as your words"}},` +
	`"required":["key","url"],"additionalProperties":false}}]`)

func runMCP(sp *SwapPoint) {
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	var wg sync.WaitGroup
	// The requests being answered. A client that cancels one or closes the
	// input no longer waits for it (section 8).
	var mu sync.Mutex
	live := map[*mcpLive]bool{}
	leave := func(all bool, id any) {
		mu.Lock()
		defer mu.Unlock()
		for c := range live {
			if all || c.id != nil && c.id == id {
				c.gone.Store(true)
			}
		}
	}
	for {
		line, err := in.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var m rpcMsg
			if jerr := json.Unmarshal(line, &m); jerr != nil {
				rpcError([]byte("null"), -32700, "parse error")
			} else if len(m.ID) > 0 && string(m.ID) != "null" {
				c := &mcpLive{id: rpcID(m.ID)}
				mu.Lock()
				live[c] = true
				mu.Unlock()
				wg.Add(1)
				go func(m rpcMsg) {
					defer wg.Done()
					sp.mcpCall(m, c.gone.Load)
					mu.Lock()
					delete(live, c)
					mu.Unlock()
				}(m)
			} else if m.Method == "notifications/cancelled" {
				var p struct {
					RequestID json.RawMessage `json:"requestId"`
				}
				if json.Unmarshal(m.Params, &p) == nil {
					leave(false, rpcID(p.RequestID))
				}
			}
		}
		if err != nil {
			break
		}
	}
	leave(true, nil)
	wg.Wait()
}

type mcpLive struct {
	id   any
	gone atomic.Bool
}

// rpcID reads a JSON-RPC id, a string or a number, so that two spellings of
// one id are equal; nil for anything else.
func rpcID(raw json.RawMessage) any {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	switch v.(type) {
	case string, float64:
		return v
	}
	return nil
}

// Metadata is scoped to one stdio request. Ordinary legacy calls carry no version.
func (m rpcMsg) modernRequest() (modern, ok bool) {
	var params struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if len(m.Params) > 0 && json.Unmarshal(m.Params, &params) != nil {
		rpcError(m.ID, -32602, "invalid params")
		return false, false
	}
	meta := params.Meta
	if m.Method != "server/discover" && meta[mcpPrefix+"protocolVersion"] == nil && meta[mcpPrefix+"clientCapabilities"] == nil && meta[mcpPrefix+"clientInfo"] == nil && meta[mcpPrefix+"logLevel"] == nil {
		return false, true
	}
	var version string
	if json.Unmarshal(meta[mcpPrefix+"protocolVersion"], &version) != nil || !mcpDate.MatchString(version) {
		rpcError(m.ID, -32602, "Invalid protocol version metadata")
		return false, false
	}
	switch version {
	case mcpVersion:
		var caps map[string]json.RawMessage
		if json.Unmarshal(meta[mcpPrefix+"clientCapabilities"], &caps) != nil || caps == nil {
			rpcError(m.ID, -32602, "Missing or invalid client capabilities")
			return false, false
		}
		return true, true
	case mcpLegacy:
		return false, true
	default:
		data := newObj().raw("supported", mcpVersions).str("requested", version).bytes()
		err := newObj().num("code", -32022).str("message", "Unsupported protocol version").raw("data", data).bytes()
		mcpSend(newObj().str("jsonrpc", "2.0").raw("id", m.ID).raw("error", err).bytes())
		return false, false
	}
}

func (sp *SwapPoint) mcpCall(m rpcMsg, gone func() bool) {
	modern, ok := m.modernRequest()
	if !ok {
		return
	}
	reply := func(result *jobj) {
		if modern {
			result.str("resultType", "complete").raw("_meta", newObj().raw(mcpPrefix+"serverInfo", mcpInfo).bytes())
		}
		rpcResult(m.ID, result.bytes())
	}
	switch m.Method {
	case "server/discover":
		if !modern {
			rpcError(m.ID, -32601, "method not found")
			return
		}
		reply(newObj().raw("supportedVersions", mcpVersions).raw("capabilities", []byte(`{"tools":{}}`)))
	case "initialize":
		if modern {
			rpcError(m.ID, -32601, "method not found")
			return
		}
		reply(newObj().str("protocolVersion", mcpLegacy).raw("capabilities", []byte(`{"tools":{"listChanged":false}}`)).raw("serverInfo", mcpInfo))
	case "ping":
		if modern {
			rpcError(m.ID, -32601, "method not found")
			return
		}
		reply(newObj())
	case "tools/list":
		reply(newObj().raw("tools", toolsJSON))
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(m.Params, &p); err != nil {
			rpcError(m.ID, -32602, "invalid params")
			return
		}
		switch p.Name {
		case "list_keys":
			sc := newObj().raw("keys", keyList(sp.keyObjects(nil))).bytes()
			reply(toolResult(sc, false))
		case "http_request":
			sc, isErr := sp.mcpHTTP(p.Arguments, gone)
			reply(toolResult(sc, isErr))
		default:
			rpcError(m.ID, -32602, "unknown tool")
		}
	default:
		rpcError(m.ID, -32601, "method not found")
	}
}

func toolResult(structured []byte, isErr bool) *jobj {
	content := "[" + string(newObj().str("type", "text").str("text", string(structured)).bytes()) + "]"
	return newObj().raw("content", []byte(content)).raw("structuredContent", structured).boolean("isError", isErr)
}

func mcpProblem(code string, status int, detail string) ([]byte, bool) {
	return problem(code, status, detail), true
}

// currentHandle gives the key's live handle, renewing an expired one.
func (sp *SwapPoint) currentHandle(name string) string {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	sp.renewExpired()
	return sp.current[name]
}

func (sp *SwapPoint) mcpHTTP(a map[string]any, gone func() bool) ([]byte, bool) {
	// What the schema says, and nothing else: a body that is not a string would
	// otherwise go out as no body at all. A null is a member left out.
	for n, v := range a {
		_, isStr := v.(string)
		_, isObj := v.(map[string]any)
		switch n {
		case "key", "url", "method", "body", "reason":
			if v != nil && !isStr {
				return mcpProblem("bad-request", 400, n+" must be a string")
			}
		case "headers":
			if v != nil && !isObj {
				return mcpProblem("bad-request", 400, "headers must be an object of strings")
			}
		default:
			return mcpProblem("bad-request", 400, "http_request takes key, url, method, headers, body and reason")
		}
	}
	name, _ := a["key"].(string)
	k := sp.keys[name]
	if k == nil {
		return mcpProblem("unknown-key", 404, "no key by that name; call list_keys")
	}
	u, _ := a["url"].(string)
	method := "GET"
	if mv, ok := a["method"].(string); ok && mv != "" {
		method = strings.ToUpper(mv)
	}
	if method == "" || strings.Trim(method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return mcpProblem("bad-request", 400, "not an HTTP method")
	}
	if len(u) < 8 || !strings.EqualFold(u[:8], "https://") {
		return mcpProblem("bad-host", 400, "the url must be https://host/path")
	}
	rest := u[8:]
	if strings.ContainsRune(rest, '#') {
		return mcpProblem("bad-host", 400, "the url has a fragment")
	}
	cut := strings.IndexAny(rest, "/?")
	authority, target := rest, ""
	if cut >= 0 {
		authority, target = rest[:cut], rest[cut:]
	}
	if strings.ContainsAny(authority, "@") {
		return mcpProblem("bad-host", 400, "the url has userinfo")
	}
	if target == "" {
		target = "/"
	} else if target[0] == '?' {
		target = "/" + target
	}
	handle := sp.currentHandle(name)
	var hdrs []Header
	if hm, ok := a["headers"].(map[string]any); ok {
		names := make([]string, 0, len(hm))
		for n := range hm {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			v, ok := hm[n].(string)
			if !ok || !isToken(n) || strings.ContainsAny(v, "\r\n\x00") {
				return mcpProblem("bad-request", 400, "headers must be an object of strings")
			}
			if strings.HasPrefix(strings.ToLower(n), "sti-") {
				return mcpProblem("site-shape", 403, "STI-* headers are set by the swap point, not the tool")
			}
			hdrs = append(hdrs, Header{n, v})
		}
	}
	if k.Site.isQuery() {
		_, q, hasQ := strings.Cut(target, "?")
		if hasQ {
			for _, p := range strings.Split(q, "&") {
				n, _, _ := strings.Cut(p, "=")
				if n == k.Site.Query || fullyDecode(n, true) == k.Site.Query {
					return mcpProblem("site-shape", 403, "the url already holds the key's query parameter")
				}
			}
			if q == "" {
				target += k.Site.Query + "=" + k.Site.Prefix + handle
			} else {
				target += "&" + k.Site.Query + "=" + k.Site.Prefix + handle
			}
		} else {
			target += "?" + k.Site.Query + "=" + k.Site.Prefix + handle
		}
	} else if b := k.Site.Basic; b != nil {
		hdrs = append(hdrs, Header{"Authorization", basicOf(b.Username, handle)})
	} else if v4 := k.Site.SigV4; v4 != nil {
		hdrs = append(hdrs, Header{"Authorization", "AWS4-HMAC-SHA256 Credential=" + handle + "/" + amzDate(sp.nowMs())[:8] + "/" + v4.Region + "/" + v4.Service +
			"/aws4_request, SignedHeaders=host, Signature=" + strings.Repeat("0", 64)})
	} else {
		hdrs = append(hdrs, Header{k.Site.Header, strings.Replace(k.Site.Template, "{secret}", k.Site.Prefix+handle, 1)})
	}
	var body []byte
	if b, ok := a["body"].(string); ok {
		if int64(len(b)) > sp.cfg.MaxBody {
			return mcpProblem("too-large", 413, "the body is longer than max_body")
		}
		body = []byte(b)
		hdrs = append(hdrs, Header{"Content-Length", strconv.Itoa(len(body))})
	}
	if r, ok := a["reason"].(string); ok && r != "" {
		hdrs = append(hdrs, Header{"STI-Reason", encodeURIComponent([]byte(r))})
	}
	req := &Request{Method: method, Target: "/" + authority + target, Proto: "HTTP/1.1", Headers: hdrs, Body: body,
		Peer: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, gone: gone}
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	sp.route(req, bw)
	bw.Flush()
	resp, err := http.ReadResponse(bufio.NewReader(&buf), &http.Request{Method: method})
	if err != nil {
		return mcpProblem("upstream", 502, "no response")
	}
	rb, _ := io.ReadAll(resp.Body)
	if code := resp.Header.Get("STI-Refusal"); code != "" {
		return rb, true
	}
	if resp.StatusCode == 502 && strings.Contains(resp.Header.Get("Content-Type"), "problem") {
		return rb, true
	}
	names := make([]string, 0, len(resp.Header))
	for n := range resp.Header {
		names = append(names, n)
	}
	sort.Strings(names)
	ho := newObj()
	for _, n := range names {
		ln := strings.ToLower(n)
		if ln == "transfer-encoding" || ln == "content-length" || ln == "connection" {
			continue
		}
		ho.str(ln, strings.Join(resp.Header[n], ", "))
	}
	return newObj().num("status", int64(resp.StatusCode)).raw("headers", ho.bytes()).str("body", string(rb)).bytes(), false
}
