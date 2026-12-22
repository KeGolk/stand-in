package swappoint

import (
	"bufio"
	"bytes"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type dec struct {
	req         *Request
	method      string
	host        string // normalised once step 1 passes
	rest        string // {target}
	pathPart    string
	query       string // without '?'
	bodySHA     string
	bodyHandles int // handles passed in the body under body_handles "pass"
	consumer    string
	remote      bool
	links       []*Link
	key         *Key
	qStart      int // query-site parameter bounds in rest
	qEnd        int
	approved    string
	approval    string
	proof       string   // the mark of the DPoP proof taken (section 9)
	pass        string   // section 8.2: the pass that gave the approval
	charged     []charge // what step 8 took, given back when the request is not sent
	chargeMs    int64
	rn          int64 // the forward receipt's n, for the notice line after the response
	atMs        int64 // when the decision was taken: a SigV4 signature's date
	rec         *handleRec
	hours       []*Detail // the key's policy and the details that limit the hours
}

type charge struct {
	id          string
	rate, quota bool
}

// thisHop names the headers for the swap point's hop only (RFC 9110 7.6.1).
// Expect too: it has been answered here.
var thisHop = map[string]bool{"connection": true, "keep-alive": true, "transfer-encoding": true, "upgrade": true,
	"proxy-connection": true, "te": true, "trailer": true, "host": true, "content-length": true, "expect": true}

// forThisHop drops the hop-by-hop headers and every header Connection names,
// read as section 5 reads a header value. Proxy-Authorization stays, to be
// searched for handles (step 3); it is never sent on.
func forThisHop(hs []Header) []Header {
	named := map[string]bool{}
	for _, h := range hs {
		if asciiLower(h.Name) == "connection" {
			for _, t := range strings.Split(h.Value, ",") {
				named[fieldText(t)] = true
			}
		}
	}
	out := make([]Header, 0, len(hs))
	for _, h := range hs {
		if n := asciiLower(h.Name); n == "proxy-authorization" || !thisHop[n] && !named[n] {
			out = append(out, h)
		}
	}
	return out
}

// wantsUpgrade says whether a request asks to change protocol: an Upgrade
// header, `upgrade` listed in Connection, or HTTP2-Settings (h2c).
func wantsUpgrade(req *Request) bool {
	if _, n := req.get("Upgrade"); n > 0 {
		return true
	}
	if _, n := req.get("HTTP2-Settings"); n > 0 {
		return true
	}
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "Connection") {
			for _, t := range strings.Split(h.Value, ",") {
				if fieldText(t) == "upgrade" {
					return true
				}
			}
		}
	}
	return false
}

func (d *dec) receipt() *rcpt {
	r := &rcpt{method: d.method, host: d.host, path: d.rest, consumer: d.consumer, bodySHA: d.bodySHA,
		approved: d.approved, approval: d.approval, proof: d.proof, pass: d.pass, bodyHandles: d.bodyHandles}
	if d.key != nil {
		r.name = d.key.Name
	}
	return r
}

func refuse(code, detail string) *refusal { return &refusal{code: code, detail: detail} }

// routable says whether a target is /{host} or /{host}/...: a host that is not
// empty and holds no '?' or '#' (section 7.1). Anything else is 404.
func routable(t string) bool {
	if len(t) < 2 || t[0] != '/' {
		return false
	}
	h, _, _ := strings.Cut(t[1:], "/")
	return h != "" && !strings.ContainsAny(h, "?#")
}

// splitTarget splits "/{host}{target}". The host ends at the first '/'.
func splitTarget(t string) (string, string) {
	h, rest, ok := strings.Cut(t[1:], "/")
	if !ok {
		return h, ""
	}
	return h, "/" + rest
}

// whatwgPath serialises a path the way the WHATWG URL parser does for a
// special scheme: dot segments resolved, the path percent-encode set encoded.
func whatwgPath(p string) string {
	segs := strings.Split(p[1:], "/")
	var out []string
	for i, s := range segs {
		last := i == len(segs)-1
		ls := strings.ToLower(s)
		switch ls {
		case "..", ".%2e", "%2e.", "%2e%2e":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
			continue
		case ".", "%2e":
			if last {
				out = append(out, "")
			}
			continue
		}
		var b strings.Builder
		for k := 0; k < len(s); k++ {
			c := s[k]
			if c < 0x21 || c > 0x7e || strings.IndexByte("\"#<>?`{}", c) >= 0 {
				b.Write(pctByte(nil, c))
			} else {
				b.WriteByte(c)
			}
		}
		out = append(out, b.String())
	}
	return "/" + strings.Join(out, "/")
}

func whatwgQuery(q string) string {
	var b strings.Builder
	for k := 0; k < len(q); k++ {
		c := q[k]
		if c < 0x21 || c > 0x7e || strings.IndexByte("\"#<>'", c) >= 0 {
			b.Write(pctByte(nil, c))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// exactTarget is the section 7.1 rule.
func exactTarget(rest string) bool {
	if !strings.HasPrefix(rest, "/") {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c < 0x21 || c > 0x7e || c == '#' || c == '\\' {
			return false
		}
	}
	p, q, hasQ := strings.Cut(rest, "?")
	// An empty query is not exact: most HTTP clients send "/x?" as "/x".
	if hasQ && q == "" {
		return false
	}
	again := whatwgPath(p)
	if hasQ {
		again += "?" + whatwgQuery(q)
	}
	return again == rest
}

func plainPath(p string) bool {
	l := strings.ToLower(p)
	for _, bad := range []string{"%2e", "%2f", "%5c", "%25", "%3b", "//"} {
		if strings.Contains(l, bad) {
			return false
		}
	}
	for _, s := range strings.Split(p, "/") {
		base, _, _ := strings.Cut(s, ";")
		if base == "." || base == ".." {
			return false
		}
	}
	return true
}

func fullyDecode(s string, plus bool) string {
	for i := 0; i < 4; i++ {
		n := percentDecode(s, plus)
		if n == s {
			break
		}
		s = n
	}
	return s
}

// overrides are the fields a server is known to take a method from: _method
// (Rack, Laravel, Symfony), _HttpMethod (Salesforce), $httpMethod and
// $httpHeaders (Google's Closure RPC client), and the header names some servers
// read as a field too (ASP.NET MVC and Catalyst write a hidden field).
var overrides = map[string]bool{"_method": true, "_httpmethod": true, "$httpmethod": true, "$httpheaders": true,
	"x-http-method-override": true, "x-http-method": true, "x-method-override": true, "x-tunneled-method": true}

const longestOverride = len("x-http-method-override")

// phpName reads a field name the way PHP does (section 7.4 step 7).
func phpName(n string) string {
	n = strings.TrimLeftFunc(n, isWS)
	if i := strings.IndexByte(n, '['); i >= 0 && strings.IndexByte(n[i:], ']') >= 0 {
		n = n[:i]
	}
	// A space at the end reads as '_', any other white space there is dropped.
	n = strings.TrimRightFunc(n, func(r rune) bool { return r != ' ' && isWS(r) })
	if len(n) > longestOverride {
		return "" // none of the names on the list
	}
	return asciiLower(phpMangle.Replace(n))
}

// readsAs says whether hit takes a name as PHP reads it. PHP ends a name at a
// NUL (_method%00x is _method) and other readers drop the NUL: both count.
func readsAs(n string, hit func(string) bool) bool {
	if hit(phpName(n)) {
		return true
	}
	i := strings.IndexByte(n, 0)
	return i >= 0 && (hit(phpName(n[:i])) || hit(phpName(strings.ReplaceAll(n, "\x00", ""))))
}

// isOverride: a field name, percent-decoded until nothing changes and at most
// four times (an upstream behind a proxy may decode a name encoded twice).
func isOverride(n string) bool {
	return readsAs(fullyDecode(n, true), func(s string) bool { return overrides[s] })
}

func isMethodKey(k string) bool {
	return readsAs(k, func(s string) bool { return s == "_method" })
}

// isWS is white space in the override checks, one set in both
// implementations: Go's unicode.IsSpace and JavaScript's \s together (IsSpace
// has U+0085, \s has U+FEFF). wsClass is the same set for a regexp.
func isWS(r rune) bool { return unicode.IsSpace(r) || r == '\ufeff' }

const wsClass = `\t\n\v\f\r \x{0085}\x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}`

var phpMangle = strings.NewReplacer(" ", "_", ".", "_", "[", "_")

// formHasMethod reads the names of a query or a form body: after one leading
// '?', split at '&' and at ';', which HTML 4.01 told servers to take as well
// and some still do.
func formHasMethod(s string) bool {
	s = strings.TrimPrefix(s, "?")
	for len(s) > 0 {
		p := s
		if i := strings.IndexAny(s, "&;"); i >= 0 {
			p, s = s[:i], s[i+1:]
		} else {
			s = ""
		}
		name, _, _ := strings.Cut(p, "=")
		if isOverride(name) {
			return true
		}
	}
	return false
}

const (
	wsRun     = `[` + wsClass + `]*`
	nameValue = wsRun + `=` + wsRun + `(?:"([^"]*)"|([^;` + wsClass + `]+))`
)

// An RFC 2231 name: name*=charset'lang'%XX..., which Go's mime package
// decodes; and a continuation (name*0=), which no check here reassembles, so
// it counts as an override outright.
var (
	multipartNameRe = regexp.MustCompile(`(?i)name` + nameValue)
	multipartExtRe  = regexp.MustCompile(`(?i)name` + wsRun + `\*` + nameValue)
	multipartContRe = regexp.MustCompile(`(?i)name` + wsRun + `\*` + wsRun + `[0-9]+` + wsRun + `\*?` + wsRun + `=`)
	nameStarRe      = regexp.MustCompile(`(?i)name` + wsRun + `\*`)
	// A "_method" key and a colon anywhere: what a JSON key looks like to a
	// reader that does not stop at the first error.
	methodKeyRe = regexp.MustCompile(`(?i)"_method"` + wsRun + `:`)
	backslashRe = regexp.MustCompile(`(?s)\\(.)`)
)

func multipartHasMethod(b []byte) bool {
	for _, m := range multipartNameRe.FindAllSubmatch(b, -1) {
		n := string(m[1]) + string(m[2])
		// As it stands, and with its backslashes dropped, which is how Rack
		// unquotes it.
		if isOverride(n) || strings.IndexByte(n, '\\') >= 0 && isOverride(backslashRe.ReplaceAllString(n, "$1")) {
			return true
		}
	}
	if !hasNameStar(b) {
		return false
	}
	if multipartContRe.Match(b) {
		return true
	}
	for _, m := range multipartExtRe.FindAllSubmatch(b, -1) {
		n := string(m[1]) + string(m[2])
		if parts := strings.SplitN(n, "'", 3); len(parts) == 3 {
			n = parts[2]
		}
		if !decodesUTF8(n) || isOverride(n) {
			return true
		}
	}
	return false
}

// decodesUTF8 says whether every % in s starts an escape and s decodes to
// UTF-8. A name that does not is refused: a lenient reader could take it.
func decodesUTF8(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) {
			return false
		}
		_, ok1 := unhex(s[i+1])
		_, ok2 := unhex(s[i+2])
		if !ok1 || !ok2 {
			return false
		}
		i += 2
	}
	return utf8.ValidString(percentDecode(s, false))
}

// hasNameStar says whether b holds "name", in any case, then white space and
// '*': the start of an RFC 2231 parameter, which may split "method" in pieces.
func hasNameStar(b []byte) bool {
	return containsFold(b, "name") && nameStarRe.Match(b)
}

func jsonHasMethod(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if isMethodKey(k) || jsonHasMethod(x) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if jsonHasMethod(x) {
				return true
			}
		}
	}
	return false
}

const maxJSONDepth = 64

// looksJSON says whether a body starts, after white space and a BOM, like a
// JSON object or array.
func looksJSON(b []byte) bool {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	for _, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '{', '[':
			return true
		}
		return false
	}
	return false
}

// jsonTooDeep says whether a JSON text nests deeper than maxJSONDepth.
func jsonTooDeep(b []byte) bool {
	if bytes.Count(b, []byte("{"))+bytes.Count(b, []byte("[")) <= maxJSONDepth {
		return false
	}
	depth, inStr, esc := 0, false, false
	for _, c := range b {
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			if depth++; depth > maxJSONDepth {
				return true
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// mayHoldMethod is a prefilter, read on the body with NUL bytes removed: a
// body can only name _method in a way the checks read if it holds "method" in
// some case, an escape (%, \) that could spell it, or an RFC 2231 name*, whose
// pieces could. A body with a NUL in it always goes through the checks.
func mayHoldMethod(b []byte) bool {
	return bytes.IndexByte(b, '%') >= 0 || bytes.IndexByte(b, '\\') >= 0 ||
		containsFold(b, "method") || containsFold(b, "httpheaders") || hasNameStar(b)
}

// bodyHasMethod runs the step 7 body checks on one reading of the body; may
// is the prefilter's answer for the whole body. A body that looks like JSON
// and nests deeper than 64 levels counts as an override; so does one that
// looks like JSON and does not parse while it is sent as JSON (jsonType),
// since a lenient parser upstream (Jackson stops after the first value) could
// read a _method key in it.
func bodyHasMethod(b []byte, may, jsonType bool) bool {
	isJSON := looksJSON(b)
	if isJSON && jsonTooDeep(b) {
		return true
	}
	if !may {
		return false
	}
	if formHasMethod(string(b)) || multipartHasMethod(b) || methodKeyRe.Match(b) {
		return true
	}
	if isJSON {
		v, err := parseAny(b)
		if err != nil {
			return jsonType
		}
		return jsonHasMethod(v)
	}
	return false
}

// rewritesPath: a header that rewrites the path upstream, on every request
// that carries a handle. A name that is url, uri or path, or ends in one after
// '-' or '_', in any case: Symfony and Zend Framework routed on X-Original-URL
// and X-Rewrite-URL (CVE-2018-14773; PHP reads '_' as '-'), and proxies set
// X-Original-URI, X-Forwarded-Uri and X-Envoy-Original-Path.
func rewritesPath(hs []Header) bool {
	for _, h := range hs {
		n := asciiLower(h.Name)
		for _, w := range []string{"url", "uri", "path"} {
			if n == w || strings.HasSuffix(n, "-"+w) || strings.HasSuffix(n, "_"+w) {
				return true
			}
		}
	}
	return false
}

func methodOverride(req *Request, query string) bool {
	for _, h := range req.Headers {
		if containsFold(h.Name, "method") && !strings.EqualFold(h.Name, "access-control-request-method") {
			return true
		}
	}
	if query != "" && formHasMethod(query) {
		return true
	}
	if len(req.Body) == 0 {
		return false
	}
	// Read as UTF-8: a byte that is not part of a character stands for U+FFFD, so
	// it cannot join an escape beside it.
	body := req.Body
	if !utf8.Valid(body) {
		body = bytes.ToValidUTF8(body, []byte("\ufffd"))
	}
	bare := stripNUL(body)
	nul := len(bare) != len(body)
	may := nul || mayHoldMethod(bare)
	// Sent as JSON: no Content-Type, an empty one, or one with json in it in
	// any case (LiteLLM GHSA-6g5v-v6mm-qqfv skipped its checks for a type in
	// capitals).
	ct, _ := req.get("Content-Type")
	jsonType := ct == "" || containsFold(ct, "json")
	if bodyHasMethod(body, may, jsonType) {
		return true
	}
	if nul && bodyHasMethod(bare, may, jsonType) {
		return true
	}
	return false
}

// encodedBody is the first check of step 7: the body must be what the checks read.
func encodedBody(req *Request) bool {
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "Content-Encoding") {
			for _, c := range strings.Split(h.Value, ",") {
				if c = fieldText(c); c != "" && c != "identity" {
					return true
				}
			}
		}
		if strings.EqualFold(h.Name, "Content-Type") {
			for _, part := range strings.Split(h.Value, ";")[1:] {
				k, v, _ := strings.Cut(part, "=")
				if fieldText(k) == "charset" {
					v = strings.Trim(fieldText(v), `"`)
					if v != "utf-8" && v != "utf8" && v != "us-ascii" {
						return true
					}
				}
			}
		}
	}
	return false
}

func inHours(h, s, e int) bool {
	if s < e {
		return h >= s && h < e
	}
	return h >= s || h < e
}

func isRead(m string) bool { return m == "GET" || m == "HEAD" || m == "OPTIONS" }

func (sp *SwapPoint) hostBound(h string) bool {
	o := "https://" + h
	for _, k := range sp.cfg.Keys {
		for _, l := range k.Policy.Locations {
			if l == o {
				return true
			}
		}
	}
	return false
}

// decide runs steps 1 to 8. Parsing, the body checks and the signatures run
// without the lock; only what reads or changes shared state holds it. It
// returns the approval mode the request needs (0 none) or a refusal.
func (sp *SwapPoint) decide(d *dec) (int, *refusal) {
	req := d.req
	// The headers the decision reads are the ones that go on (7.4 step 1):
	// hop-by-hop ones, and every one Connection names, are dropped first.
	// Whether it asks for an upgrade is read before, from all of them.
	upgrade := wantsUpgrade(req)
	req.Headers = forThisHop(req.Headers)
	nowMs := sp.nowMs()
	now := floorDiv(nowMs, 1000)
	// The consumer is known from the start (section 9): remote when the
	// request carries a grant or this is a relay, local otherwise.
	if _, ng := req.get("STI-Grant"); ng > 0 || sp.cfg.Relay {
		d.consumer = "remote"
	} else {
		d.consumer = "local"
	}

	// 1. Host.
	rawHost, rest := splitTarget(req.Target)
	d.host, d.rest = rawHost, rest
	h, ok := normHost(rawHost)
	// A host no key is bound to can be a value the agent typed, in lower case
	// once it is a host name, or the part of one before its first '/': neither
	// member of the receipt says it then (section 9), nor does the refusal.
	bound, hides := ok && sp.hostBound(h), false
	if !bound && !sp.scrub.Load().nameClean(rawHost+rest) {
		d.host, d.rest, hides = receiptWithheld, receiptWithheld, true
	}
	if !ok {
		return 0, refuse("bad-host", "the host is not a plain host name")
	}
	if !hides {
		d.host = h
	}
	// 2. Method, target and binding. TRACE echoes the request, value and all;
	// CONNECT is a tunnel no rule sees into; a body on GET or HEAD has no
	// meaning (RFC 9110 9.3.1) and is how requests get smuggled.
	if req.Method == "" || strings.Trim(req.Method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return 0, refuse("bad-request", "method must be uppercase ASCII letters")
	}
	if req.Method == "TRACE" || req.Method == "CONNECT" {
		return 0, refuse("bad-request", "TRACE and CONNECT are not forwarded")
	}
	// An upgrade (WebSocket, h2c) turns the connection into a stream no rule
	// or scrub sees into.
	if upgrade {
		return 0, refuse("bad-request", "an upgrade is not forwarded")
	}
	if (req.Method == "GET" || req.Method == "HEAD") && len(req.Body) > 0 {
		return 0, refuse("bad-request", "a "+req.Method+" request has no body")
	}
	if _, nct := req.get("Content-Type"); nct > 1 {
		return 0, refuse("bad-request", "Content-Type is sent more than once")
	}
	if rest == "" {
		rest = "/"
		if !hides {
			d.rest = rest
		}
	}
	if !exactTarget(rest) {
		return 0, refuse("path-not-plain", "the target is not exact")
	}
	d.pathPart, d.query, _ = strings.Cut(rest, "?")
	if !bound {
		return 0, refuse("host-not-bound", d.host+" is not bound to any key")
	}
	// 3. Where the handles are.
	plain := gunzipped(req, sp.cfg.MaxBody)
	inBody := len(findHandles(req.Body))
	if plain != nil {
		inBody = len(findHandles(plain))
	}
	type found struct {
		h   string
		hdr int
		pos int
	}
	var fs []found
	for i, hd := range req.Headers {
		for _, m := range findHandles(hd.Value) {
			fs = append(fs, found{hd.Value[m.start:m.end], i, m.start})
		}
		if c := basicCredential(hd.Value); c != "" {
			for _, m := range findHandles(c) {
				fs = append(fs, found{c[m.start:m.end], i, m.start})
			}
		}
	}
	for _, m := range findHandles(rest) {
		fs = append(fs, found{rest[m.start:m.end], -1, m.start})
	}
	// In the body only when the one handle in the headers and target is a
	// key's whose body_handles is "pass" (an agent's own transcript, sent back
	// each turn); those then go out as they are.
	if inBody > 0 {
		var rec *handleRec
		if len(fs) == 1 {
			sp.mu.Lock()
			rec = sp.handles[fs[0].h]
			sp.mu.Unlock()
		}
		if rec == nil || !rec.key.PassBody {
			return 0, refuse("handle-outside-site", "a handle is in the body")
		}
		d.bodyHandles = inBody
	}
	if len(fs) > 1 {
		return 0, refuse("one-handle", "more than one handle in the headers and target")
	}
	if len(fs) == 1 && fs[0].hdr == -1 {
		if fs[0].pos < len(d.pathPart) {
			return 0, refuse("handle-outside-site", "a handle is in the path")
		}
		// Issued handles are never forgotten and a key's site never
		// changes, so this short look needs no more than a moment's lock.
		sp.mu.Lock()
		rec := sp.handles[fs[0].h]
		sp.mu.Unlock()
		if rec == nil || !rec.key.Site.isQuery() || !handleCheckOK(fs[0].h) {
			return 0, refuse("handle-outside-site", "a handle in the query that is not a query-site handle")
		}
	}
	// The step 7 body checks, done here so they run without the lock.
	// A Basic site reads one gzip coding as it decompresses (git compresses
	// its fetch requests); the body still goes as it was sent.
	var encoded, override bool
	if len(fs) == 1 {
		view := req
		if plain != nil {
			sp.mu.Lock()
			r := sp.handles[fs[0].h]
			sp.mu.Unlock()
			if r != nil && r.key.Site.Basic != nil {
				v := *req
				v.Body = plain
				v.Headers = nil
				for _, h := range req.Headers {
					if !strings.EqualFold(h.Name, "Content-Encoding") {
						v.Headers = append(v.Headers, h)
					}
				}
				view = &v
			}
		}
		encoded = encodedBody(view)
		override = !encoded && methodOverride(view, d.query)
	}
	// 4. Remote: the signatures first, without the lock.
	grant, ng := req.get("STI-Grant")
	var proofMark string
	if ng > 0 || sp.cfg.Relay {
		d.remote = true
		d.consumer = "remote"
		if ng != 1 {
			return 0, refuse("consumer-proof", "a grant and a DPoP proof are required")
		}
		proof, np := req.get("DPoP")
		if np != 1 {
			return 0, refuse("consumer-proof", "one DPoP proof is required")
		}
		links, err := sp.verifyChain(grant, now)
		if err != nil {
			sp.debugf("grant: %v", err)
			return 0, refuse("consumer-proof", "the grant does not verify")
		}
		ct, _ := req.get("Content-Type")
		in := proofInput{
			proof:  proof,
			method: req.Method,
			htu:    sp.cfg.PublicURL + "/" + h + d.pathPart,
			grant:  grant,
			rqh:    sha256b64u([]byte(jsArray(req.Method, sp.cfg.publicPath+"/"+h+rest, d.bodySHA, latin1(fieldText(ct))))),
		}
		leaf := links[len(links)-1]
		if proofMark, err = checkProof(in, leaf, now); err != nil {
			sp.debugf("proof: %v", err)
			return 0, refuse("consumer-proof", "the DPoP proof does not verify")
		}
		d.links = links
	} else {
		d.consumer = "local"
	}

	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.decisions++; sp.decisions%1024 == 0 {
		sp.sweep(now, nowMs)
	}
	if d.remote {
		for _, l := range d.links {
			if sp.revoked[l.jti] {
				return 0, refuse("consumer-proof", "the grant holds a revoked link")
			}
		}
		if !sp.proofs.use(proofMark, now) {
			return 0, refuse("consumer-proof", "the DPoP proof was used before")
		}
		d.proof = proofMark
		leaf := d.links[len(d.links)-1]
		consumer := "grant:" + leaf.sub + ":" + leaf.jti
		if !sp.claim(consumer, leaf, len(d.links) == 1, now) {
			return 0, refuse("consumer-proof", "another holder has a grant with this sub and jti")
		}
		d.consumer = consumer
	}
	if len(fs) == 0 {
		if d.remote {
			return 0, refuse("out-of-grant", "a remote request must carry a handle")
		}
		return 0, nil
	}
	// 5. The key.
	f := fs[0]
	rec := sp.handles[f.h]
	if rec == nil || rec.rotated || !handleCheckOK(f.h) {
		return 0, refuse("unknown-handle", "this swap point did not issue that handle, or it was rotated")
	}
	k := rec.key
	d.key = k
	d.rec = rec
	if rec.exp > 0 && nowMs >= rec.exp {
		return 0, refuse("expired", "the handle expired; read the manifest again")
	}
	d.atMs = nowMs
	if v4 := k.Site.SigV4; v4 != nil {
		// The handle is the access key id of the agent's own SigV4 header; the
		// signature is not checked and is replaced.
		if f.hdr == -1 || !strings.EqualFold(req.Headers[f.hdr].Name, "Authorization") {
			return 0, refuse("handle-outside-site", "the handle goes only in Authorization, as the SigV4 access key id")
		}
		m := agentAuthRe.FindStringSubmatch(req.Headers[f.hdr].Value)
		if m == nil || m[1] != f.h || m[3] != v4.Region || m[4] != v4.Service {
			return 0, refuse("site-shape", "Authorization must be AWS4-HMAC-SHA256 with the handle as the access key id, for the key's region and service")
		}
		if _, n := req.get("Authorization"); n != 1 {
			return 0, refuse("site-shape", "Authorization is sent more than once")
		}
		if _, n := req.get("X-Amz-Security-Token"); n > 0 {
			return 0, refuse("site-shape", "no session token: the swap point signs with its own key")
		}
		for _, hd := range req.Headers {
			if strings.EqualFold(hd.Name, "x-amz-content-sha256") && strings.HasPrefix(fieldText(hd.Value), "streaming-") {
				return 0, refuse("encoded-body", "a chunk-signed body cannot be signed again; send the body whole")
			}
		}
		// AWS reads a signed header as ASCII (S3 metadata too): a byte past it
		// is trimmed and hashed one way here, another there.
		for _, hd := range req.Headers {
			if l := asciiLower(hd.Name); strings.HasPrefix(l, "x-amz-") || l == "content-type" || l == "content-md5" {
				for i := 0; i < len(hd.Value); i++ {
					if c := hd.Value[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
						return 0, refuse("site-shape", "a header the swap point signs holds printable ASCII only")
					}
				}
			}
		}
		if !canonicalTarget(d.rest) {
			return 0, refuse("site-shape", "a SigV4 target is URI-encoded as AWS reads it")
		}
		if _, q, ok := strings.Cut(d.rest, "?"); ok {
			for _, p := range strings.Split(q, "&") {
				name, _, _ := strings.Cut(p, "=")
				if queryAuth[asciiLower(name)] {
					return 0, refuse("site-shape", "a SigV4 request is signed in Authorization only, never in the query (no presigned URL)")
				}
			}
		}
	} else if b := k.Site.Basic; b != nil {
		if f.hdr == -1 || !strings.EqualFold(req.Headers[f.hdr].Name, "Authorization") {
			return 0, refuse("handle-outside-site", "the handle goes only in Authorization, as a Basic login")
		}
		if req.Headers[f.hdr].Value != basicOf(b.Username, f.h) {
			return 0, refuse("site-shape", "Authorization must be exactly Basic and the base64 of "+b.Username+":<handle>")
		}
		if _, n := req.get("Authorization"); n != 1 {
			return 0, refuse("site-shape", "Authorization is sent more than once")
		}
	} else if k.Site.isQuery() {
		if f.hdr != -1 {
			return 0, refuse("handle-outside-site", "a query-site handle is in a header")
		}
		qOff := len(d.pathPart) + 1
		want := k.Site.Query + "=" + k.Site.Prefix + f.h
		start := qOff
		matched, same := false, 0
		for _, p := range strings.Split(d.query, "&") {
			end := start + len(p)
			name, _, _ := strings.Cut(p, "=")
			if name == k.Site.Query || fullyDecode(name, true) == k.Site.Query {
				same++
			}
			if f.pos >= start && f.pos < end && p == want {
				matched = true
				d.qStart, d.qEnd = start, end
			}
			start = end + 1
		}
		if !matched || same != 1 {
			return 0, refuse("site-shape", "the handle must be the whole value of its one query parameter")
		}
	} else {
		if f.hdr == -1 || !strings.EqualFold(req.Headers[f.hdr].Name, k.Site.Header) {
			return 0, refuse("handle-outside-site", "the handle is not in its header")
		}
		if _, n := req.get(k.Site.Header); n != 1 {
			return 0, refuse("site-shape", "the site header appears more than once")
		}
		want := strings.Replace(k.Site.Template, "{secret}", k.Site.Prefix+f.h, 1)
		if req.Headers[f.hdr].Value != want {
			return 0, refuse("site-shape", "the header is not the site's template")
		}
	}
	origin := "https://" + h
	if !slices.Contains(k.Policy.Locations, origin) {
		return 0, refuse("not-bound-here", "the key is not bound to "+h)
	}
	if k.HasExp && now >= k.Exp {
		return 0, refuse("expired", "the key expired")
	}
	// 6. Scope.
	pol := k.Policy
	if len(pol.Paths) > 0 || len(pol.DenyPaths) > 0 || k.Site.SigV4 != nil || d.remote {
		if !plainPath(d.pathPart) {
			return 0, refuse("path-not-plain", "the path is not plain")
		}
	}
	if rewritesPath(req.Headers) {
		return 0, refuse("path-not-plain", "a header that rewrites the path upstream (X-Original-URL, say)")
	}
	if len(pol.Actions) > 0 && !slices.Contains(pol.Actions, req.Method) {
		return 0, refuse("out-of-scope", "the key does not allow this method")
	}
	// 7. Body encoding, method override, paths, grant links.
	if encoded {
		return 0, refuse("encoded-body", "send the body uncompressed, in UTF-8")
	}
	if override {
		return 0, refuse("method-override", "a method override is not allowed with a handle")
	}
	if len(pol.Paths) > 0 && !pol.coversPath(d.pathPart) {
		return 0, refuse("out-of-scope", "the key does not allow this path")
	}
	if denied(d.pathPart, pol.DenyPaths) {
		return 0, refuse("out-of-scope", "the key may never be used on this path")
	}
	type ent struct {
		id  string
		d   *Detail
		exp int64
	}
	ents := []ent{{"key:" + k.Name, pol, 0}}
	mode := pol.Approval
	for _, l := range d.links {
		allowed := false
		for i, det := range l.details {
			if det.Identifier == k.Name && det.allows(origin, req.Method, d.pathPart) {
				allowed = true
				ents = append(ents, ent{"link:" + l.id + ":" + strconv.Itoa(i), det, l.exp})
				mode = max(mode, det.Approval)
			}
		}
		if !allowed {
			return 0, refuse("out-of-grant", "a link of the grant does not allow this request")
		}
	}
	// 8. Limits: the key first, then each link root first and each detail in
	// its order; for each, hours, then rate, then quota. Charged together.
	// The hour is the wall-clock hour in the detail's tz, else local time:
	// across a DST change, a skipped hour never matches, a repeated one twice.
	at := time.UnixMilli(nowMs)
	for _, e := range ents {
		if e.d.Hours != "" {
			d.hours = append(d.hours, e.d)
			if !e.d.openAt(at) {
				return 0, refuse("outside-hours", "outside the hours the key or grant allows")
			}
		}
		if e.d.PerMinute >= 0 {
			b := sp.budget(e.id, e.exp)
			cut := 0
			for cut < len(b.times) && b.times[cut] <= nowMs-60000 {
				cut++
			}
			b.times = b.times[cut:]
			if int64(len(b.times)) >= e.d.PerMinute {
				r := refuse("rate-limited", "the rate limit is reached")
				r.retryAfter = (b.times[0] + 60000 - nowMs + 999) / 1000
				return 0, r
			}
		}
		if e.d.Quota >= 0 && sp.budget(e.id, e.exp).used >= e.d.Quota {
			r := refuse("quota", "the quota is spent")
			r.retryAfter = 3600
			return 0, r
		}
	}
	d.chargeMs = nowMs
	for _, e := range ents {
		c := charge{id: e.id, rate: e.d.PerMinute >= 0, quota: e.d.Quota >= 0}
		if !c.rate && !c.quota {
			continue
		}
		b := sp.budget(e.id, e.exp)
		if c.rate {
			b.times = append(b.times, nowMs)
		}
		if c.quota {
			b.used++
		}
		d.charged = append(d.charged, c)
	}
	// 9 needs the approver; the caller does it without the lock.
	if mode == 2 || mode == 1 && !isRead(req.Method) {
		return mode, nil
	}
	return 0, nil
}

// openAt says whether the hours a detail names hold at a time.
func (d *Detail) openAt(at time.Time) bool {
	hour := at.Local().Hour()
	if d.loc != nil {
		hour = at.In(d.loc).Hour()
	}
	return inHours(hour, d.hs, d.he)
}

// changed looks again, once the answer to a card is in and before the receipt,
// at what can change while a card is open (section 8): the request goes out
// under what is in force then (G10). The proof was fresh and used when the
// request came, and the limits have counted it, so neither is asked twice.
// First whether the client still waits: one that left sees no answer and asks
// again, and the user would approve the same write twice.
func (sp *SwapPoint) changed(d *dec) *refusal {
	if d.req.gone != nil && d.req.gone() {
		return refuse("approval-timeout", "the client left while the card was open, so nothing was sent")
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	nowMs := sp.nowMs()
	now := floorDiv(nowMs, 1000)
	for _, l := range d.links {
		if sp.revoked[l.jti] {
			return refuse("consumer-proof", "the grant was revoked while the card was open")
		}
	}
	for _, l := range d.links {
		if l.exp <= now {
			return refuse("consumer-proof", "the grant ran out while the card was open")
		}
	}
	if d.rec.exp > 0 && nowMs >= d.rec.exp {
		return refuse("expired", "the handle expired while the card was open; read the manifest again")
	}
	if d.rec.rotated {
		return refuse("unknown-handle", "the handle was rotated while the card was open")
	}
	if d.key.HasExp && now >= d.key.Exp {
		return refuse("expired", "the key expired while the card was open")
	}
	for _, det := range d.hours {
		if !det.openAt(time.UnixMilli(nowMs)) {
			return refuse("outside-hours", "outside the hours the key or grant allows")
		}
	}
	d.atMs = nowMs
	return nil
}

// refund gives back what step 8 took from a request that is not sent: not
// approved, or refused because its receipt could not be written (section 8).
func (sp *SwapPoint) refund(d *dec) {
	if len(d.charged) == 0 {
		return
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	for _, c := range d.charged {
		b := sp.budgets[c.id]
		if b == nil {
			continue
		}
		if c.rate {
			for i := len(b.times) - 1; i >= 0; i-- {
				if b.times[i] == d.chargeMs {
					b.times = append(b.times[:i], b.times[i+1:]...)
					break
				}
			}
		}
		if c.quota && b.used > 0 {
			b.used--
		}
	}
	d.charged = nil
}

// claim takes a remote consumer's name, its leaf's sub and jti, for the
// leaf's holder key. A holder writes both itself in a grant it derives, so a
// name belongs to the key it came with first: with another key it is refused,
// or an agent could take the name of one the user trusts, and with it that
// one's place on the card, in the receipts and in a pass (section 5.4). A name
// the custodian gave (a root) wins over one a holder took. It is kept while
// the grant lives, and for the life of a pass after a card with it was
// answered. Caller holds mu.
func (sp *SwapPoint) claim(consumer string, leaf *Link, root bool, now int64) bool {
	n := sp.names[consumer]
	if n != nil && n.until > now && n.holder != leaf.cnf.thumb && (n.root || !root) {
		return false
	}
	if n == nil || n.holder != leaf.cnf.thumb {
		n = &consumerName{holder: leaf.cnf.thumb}
		sp.names[consumer] = n
	}
	n.root = n.root || root
	n.until = max(n.until, leaf.exp)
	return true
}

func (sp *SwapPoint) budget(id string, exp int64) *budget {
	b := sp.budgets[id]
	if b == nil {
		b = &budget{exp: exp}
		sp.budgets[id] = b
	}
	return b
}

// sweep drops state no request can use again: counters of links past their
// exp, rate windows that emptied with no quota spent, lapsed remembered
// reads. It runs every 1024 decisions. Caller holds mu.
func (sp *SwapPoint) sweep(now, nowMs int64) {
	for id, b := range sp.budgets {
		live := len(b.times) > 0 && b.times[len(b.times)-1] > nowMs-60000
		if b.exp > 0 && b.exp <= now || b.used == 0 && !live {
			delete(sp.budgets, id)
		}
	}
	for dg, r := range sp.remember {
		if r.until <= nowMs || r.uses <= 0 {
			delete(sp.remember, dg)
		}
	}
	for c, n := range sp.names {
		if n.until <= now {
			delete(sp.names, c)
		}
	}
}

func (sp *SwapPoint) route(req *Request, bw *bufio.Writer) bool {
	d := &dec{req: req, method: req.Method, bodySHA: sha256hex(req.Body)}
	mode, ref := sp.decide(d)
	if ref == nil && mode > 0 {
		if ref = sp.approve(d); ref == nil {
			ref = sp.changed(d)
		}
		if ref != nil {
			sp.refund(d)
		}
	}
	if ref != nil {
		sp.debugf("refused %s: %s", ref.code, ref.detail)
		sp.writeReceipt(d.receipt(), ref.code)
		// The words go to the agent and may repeat what it typed: cleaned like
		// the receipt.
		ref.detail = sp.scrub.Load().receiptText(ref.detail)
		writeRefusal(bw, req, ref)
		return true
	}
	r := d.receipt()
	if err := sp.writeReceipt(r, ""); err != nil {
		sp.refund(d)
		writeRefusal(bw, req, refuse("audit-failed", "the receipt could not be written; nothing was sent"))
		return true
	}
	d.rn = r.n
	return sp.forward(d, bw)
}
