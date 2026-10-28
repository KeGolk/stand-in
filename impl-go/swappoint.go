package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

type handleRec struct {
	key     *Key
	exp     int64 // ms; 0 for no limit
	rotated bool
}

type budget struct {
	times []int64 // ms
	used  int64
}

type remembered struct {
	until int64 // ms
	uses  int64
}

type SwapPoint struct {
	cfg        *Config
	mu         sync.Mutex
	offsetMs   int64
	keys       map[string]*Key
	handles    map[string]*handleRec
	current    map[string]string
	currentExp map[string]int64
	scrub      *Scrubber

	revoked      map[string]bool
	devices      []*pubKey
	hadDevices   bool
	stmtSeq      map[string]int64
	proofJTIs    map[string]int64
	approvalJTIs map[string]bool
	remember     map[string]*remembered
	budgets      map[string]*budget

	rmu       sync.Mutex
	rn        int64
	rprev     string
	rlines    []string
	exportKey *privKey
}

func newSwapPoint(cfg *Config) (*SwapPoint, error) {
	sp := &SwapPoint{
		cfg: cfg, keys: map[string]*Key{}, handles: map[string]*handleRec{}, current: map[string]string{},
		currentExp: map[string]int64{}, revoked: map[string]bool{}, stmtSeq: map[string]int64{},
		proofJTIs: map[string]int64{}, approvalJTIs: map[string]bool{}, remember: map[string]*remembered{},
		budgets: map[string]*budget{}, rprev: "start",
	}
	for _, k := range cfg.Keys {
		if !k.Site.isQuery() {
			for _, c := range []byte(k.value) {
				if c < 0x20 || c == 0x7f {
					return nil, errors.New("key " + k.Name + ": a header-site value holds a control character")
				}
			}
		}
		sp.keys[k.Name] = k
		sp.mintFor(k)
	}
	if len(cfg.DeviceKeys) > 0 {
		sp.devices = cfg.DeviceKeys
		sp.hadDevices = true
	}
	sp.scrub = newScrubber(cfg.Keys)
	var err error
	if sp.exportKey, err = newPrivKey(); err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(cfg.ReceiptsPath); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if l == "" {
				continue
			}
			sp.rlines = append(sp.rlines, l)
			sp.rprev = hmacHex(cfg.ReceiptKey, []byte(l))
			sp.rn++
		}
	}
	return sp, nil
}

func (sp *SwapPoint) nowMs() int64 { return time.Now().UnixMilli() + sp.offsetMs }
func (sp *SwapPoint) now() int64   { return floorDiv(sp.nowMs(), 1000) }

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

// mintFor gives a key a new handle; the old one stops at once. Caller holds mu
// (or is the constructor).
func (sp *SwapPoint) mintFor(k *Key) string {
	if old, ok := sp.current[k.Name]; ok {
		sp.handles[old].rotated = true
	}
	h := mintHandle(k.Name)
	var exp int64
	if sp.cfg.HandleTTL > 0 {
		exp = sp.nowMs() + sp.cfg.HandleTTL*1000
	}
	sp.handles[h] = &handleRec{key: k, exp: exp}
	sp.current[k.Name] = h
	sp.currentExp[k.Name] = exp
	return h
}

// handle routes one request. It returns false when the connection must close.
func (sp *SwapPoint) handle(req *Request, bw *bufio.Writer, conn net.Conn) bool {
	if !isLoopback(req.Peer) && !sp.cfg.Relay {
		writeFull(bw, req, 403, []Header{{"Content-Type", "text/plain"}}, []byte("loopback peers only\n"))
		return true
	}
	path := req.Target
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	switch {
	case path == "/.well-known/stand-in":
		if req.Method != "GET" && req.Method != "HEAD" {
			writeFull(bw, req, 405, []Header{{"Allow", "GET"}}, nil)
			return true
		}
		jsonResp(bw, req, 200, sp.manifest())
		return true
	case path == "/.well-known/stand-in/statements":
		if req.Method != "POST" {
			writeFull(bw, req, 405, []Header{{"Allow", "POST"}}, nil)
			return true
		}
		sp.statement(req, bw)
		return true
	case strings.HasPrefix(path, "/.sti-test/"):
		if !sp.cfg.TestControl || req.Method != "POST" {
			writeFull(bw, req, 404, nil, nil)
			return true
		}
		sp.control(req, bw, strings.TrimPrefix(path, "/.sti-test/"))
		return true
	case strings.HasPrefix(path, "/.well-known/"):
		writeFull(bw, req, 404, nil, nil)
		return true
	case strings.HasPrefix(req.Target, "/") && len(req.Target) > 1:
		return sp.route(req, bw, conn)
	}
	writeFull(bw, req, 404, nil, nil)
	return true
}

func (sp *SwapPoint) keyObject(k *Key) []byte {
	o := newObj().str("name", k.Name).str("handle", sp.current[k.Name]).raw("locations", strArrayJSON(k.Policy.Locations)).
		raw("site", k.Site.json())
	o.raw("actions", strArrayJSON(k.Policy.Actions))
	o.raw("paths", strArrayJSON(k.Policy.Paths))
	o.raw("limits", k.Policy.limitsJSON())
	o.str("approval", approvalNames[k.Policy.Approval]).str("exposure", "E0")
	if k.HasExp {
		o.num("exp", k.Exp)
	}
	if e := sp.currentExp[k.Name]; e > 0 {
		o.num("handle_exp", floorDiv(e, 1000))
	}
	if k.HasNote {
		o.str("note", k.Note)
	}
	host := strings.TrimPrefix(k.Policy.Locations[0], "https://")
	o.str("base_url", sp.cfg.Audience+"/"+host)
	return o.bytes()
}

// keyObjects renews expired handles and lists the key objects.
func (sp *SwapPoint) keyObjects() [][]byte {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	now := sp.nowMs()
	var out [][]byte
	for _, k := range sp.cfg.Keys {
		if e := sp.currentExp[k.Name]; e > 0 && now >= e {
			// The expired handle stays known, so it answers `expired`.
			h := mintHandle(k.Name)
			sp.handles[h] = &handleRec{key: k, exp: now + sp.cfg.HandleTTL*1000}
			sp.current[k.Name] = h
			sp.currentExp[k.Name] = now + sp.cfg.HandleTTL*1000
		}
		out = append(out, sp.keyObject(k))
	}
	return out
}

func (sp *SwapPoint) manifest() []byte {
	objs := sp.keyObjects()
	return newObj().str("stand_in", "1.0").str("audience", sp.cfg.Audience).
		raw("receipt_jwk", sp.exportKey.pub.jwkJSON()).raw("keys", append(append([]byte("["), bytes.Join(objs, []byte(","))...), ']')).bytes()
}

func problem(code string, status int, detail string) []byte {
	return newObj().str("type", "tag:ivanm.dev,2026:stand-in:refusal:"+code).
		str("title", strings.ReplaceAll(code, "-", " ")).num("status", int64(status)).str("detail", detail).bytes()
}

type refusal struct {
	code       string
	detail     string
	retryAfter int64
}

var refusalStatus = map[string]int{
	"bad-host": 400, "host-not-bound": 403, "not-bound-here": 403, "handle-outside-site": 403, "site-shape": 403,
	"one-handle": 403, "unknown-handle": 403, "expired": 403, "out-of-scope": 403, "path-not-plain": 403,
	"method-override": 403, "outside-hours": 403, "out-of-grant": 403, "rate-limited": 429, "quota": 429,
	"consumer-proof": 401, "encoded-body": 415, "approval-denied": 403, "approval-timeout": 403, "audit-failed": 503, "bad-statement": 400,
}

func writeRefusal(bw *bufio.Writer, req *Request, r *refusal) {
	st := refusalStatus[r.code]
	h := []Header{{"Content-Type", "application/problem+json"}, {"STI-Refusal", r.code}, {"Cache-Control", "no-store"}}
	if st == 401 {
		h = append(h, Header{"WWW-Authenticate", `DPoP algs="ES256"`})
	}
	if st == 429 {
		ra := r.retryAfter
		if ra < 1 {
			ra = 1
		}
		h = append(h, Header{"Retry-After", itoa(ra)})
	}
	writeFull(bw, req, st, h, problem(r.code, st, r.detail))
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

// statement takes a custodian statement (section 5.5).
func (sp *SwapPoint) statement(req *Request, bw *bufio.Writer) {
	bad := func(why string) {
		writeRefusal(bw, req, &refusal{code: "bad-statement", detail: why})
	}
	body := strings.TrimSpace(string(req.Body))
	if strings.HasPrefix(body, "{") {
		m, err := parseObj([]byte(body))
		if err != nil {
			bad("the body is neither a compact JWS nor a JSON object holding one")
			return
		}
		s, _ := asStr(m["jws"])
		if s == "" {
			s, _ = asStr(m["statement"])
		}
		body = s
	}
	j, err := parseJWS(body)
	if err != nil || sp.cfg.Custodian == nil {
		bad("not an ES256 compact JWS, or no trust anchor")
		return
	}
	if !j.verify(sp.cfg.Custodian) {
		bad("not signed by the trust anchor")
		return
	}
	typ := j.typ()
	var member string
	switch typ {
	case "sti-revocation+jwt":
		member = "revoked"
	case "sti-devices+jwt":
		member = "devices"
	default:
		bad("unknown statement type")
		return
	}
	c := j.claims
	for k := range c {
		if k != "iss" && k != "aud" && k != "iat" && k != "seq" && k != member && k != "exp" && k != "jti" {
			bad("unknown claim " + k)
			return
		}
	}
	if s, _ := asStr(c["iss"]); s != sp.cfg.CustodianID {
		bad("iss is not the custodian")
		return
	}
	if s, _ := asStr(c["aud"]); s != sp.cfg.Audience {
		bad("aud is not this swap point")
		return
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	now := sp.now()
	iat, ok := asInt(c["iat"])
	if !ok || iat > now+300 || iat < now-300 {
		bad("iat is not within 300 seconds")
		return
	}
	seq, ok := asInt(c["seq"])
	if !ok {
		bad("seq is not an integer")
		return
	}
	if last, had := sp.stmtSeq[typ]; had && seq <= last {
		bad("seq is not above the last one taken")
		return
	}
	switch member {
	case "revoked":
		l, ok := asStrList(c["revoked"])
		if !ok {
			bad("revoked is not a list of strings")
			return
		}
		for _, x := range l {
			sp.revoked[x] = true
		}
	case "devices":
		a, ok := c["devices"].([]any)
		if !ok {
			bad("devices is not a list")
			return
		}
		var keys []*pubKey
		for _, x := range a {
			m, ok := x.(map[string]any)
			if !ok {
				bad("a device is not an object")
				return
			}
			for k := range m {
				if k != "name" && k != "jwk" {
					bad("unknown device member " + k)
					return
				}
			}
			if _, ok := asStr(m["name"]); !ok {
				bad("a device has no name")
				return
			}
			pk, err := parseJWK(m["jwk"])
			if err != nil {
				bad("a device key is not a P-256 public key")
				return
			}
			keys = append(keys, pk)
		}
		sp.devices = keys
		sp.hadDevices = true
	}
	sp.stmtSeq[typ] = seq
	jsonResp(bw, req, 200, newObj().str("taken", typ).bytes())
}

// control serves the /.sti-test/ routes (section 11.1).
func (sp *SwapPoint) control(req *Request, bw *bufio.Writer, name string) {
	m, err := parseObj(req.Body)
	if err != nil {
		if len(bytes.TrimSpace(req.Body)) == 0 {
			m = map[string]any{}
		} else {
			jsonResp(bw, req, 400, newObj().str("error", "body is not a JSON object").bytes())
			return
		}
	}
	switch name {
	case "clock":
		num, ok := m["now"].(json.Number)
		f, err := num.Float64()
		if !ok || err != nil {
			jsonResp(bw, req, 400, newObj().str("error", "now").bytes())
			return
		}
		ms := int64(f * 1000)
		if f > 100000000000 { // given in milliseconds
			ms = int64(f)
		}
		sp.mu.Lock()
		sp.offsetMs = ms - time.Now().UnixMilli()
		sp.mu.Unlock()
		jsonResp(bw, req, 200, newObj().num("now", floorDiv(ms, 1000)).bytes())
	case "rotate":
		nm, _ := asStr(m["name"])
		sp.mu.Lock()
		k := sp.keys[nm]
		var h string
		if k != nil {
			h = sp.mintFor(k)
		}
		sp.mu.Unlock()
		if k == nil {
			jsonResp(bw, req, 404, newObj().str("error", "no such key").bytes())
			return
		}
		jsonResp(bw, req, 200, newObj().str("name", nm).str("handle", h).bytes())
	case "receipts-head":
		sp.rmu.Lock()
		b := newObj().num("count", sp.rn).str("last", sp.rprev).bytes()
		sp.rmu.Unlock()
		jsonResp(bw, req, 200, b)
	case "export":
		from, ok1 := asInt(m["from"])
		to, ok2 := asInt(m["to"])
		sp.rmu.Lock()
		if !ok1 || !ok2 || from < 0 || to < from || to >= sp.rn {
			sp.rmu.Unlock()
			jsonResp(bw, req, 400, newObj().str("error", "from and to must name written lines").bytes())
			return
		}
		lines := append([]string(nil), sp.rlines[from:to+1]...)
		sp.rmu.Unlock()
		claims := newObj().str("iss", sp.cfg.Audience).num("from", from).num("to", to).num("count", int64(len(lines))).
			str("lines_sha256", sha256b64u([]byte(strings.Join(lines, "\n")))).num("iat", sp.now()).bytes()
		tok, err := sp.exportKey.sign([]byte(`{"typ":"sti-export+jwt","alg":"ES256"}`), claims)
		if err != nil {
			jsonResp(bw, req, 500, newObj().str("error", "sign").bytes())
			return
		}
		jsonResp(bw, req, 200, newObj().raw("lines", strArrayJSON(lines)).str("jws", tok).bytes())
	default:
		jsonResp(bw, req, 404, newObj().str("error", "no such test route").bytes())
	}
}

// Receipts (section 9).
type rcpt struct {
	method, host, path, consumer, name string
	bodySHA, approved, approval        string
}

func (sp *SwapPoint) cleanStr(s string) string {
	s = strings.NewReplacer("\r", "", "\n", "").Replace(s)
	for i, v := range sp.scrub.values {
		if bytes.Contains([]byte(s), v) {
			s = strings.ReplaceAll(s, string(v), "[secret "+sp.scrub.names[i]+"]")
		}
	}
	return s
}

func (sp *SwapPoint) writeReceipt(r *rcpt, code string) error {
	sp.rmu.Lock()
	defer sp.rmu.Unlock()
	o := newObj().str("v", "sti1").num("n", sp.rn).
		str("ts", time.UnixMilli(sp.nowMs()).UTC().Format("2006-01-02T15:04:05.000Z")).
		str("method", sp.cleanStr(r.method)).str("host", sp.cleanStr(r.host)).str("path", sp.cleanStr(r.path))
	if r.consumer != "" {
		o.str("consumer", sp.cleanStr(r.consumer))
	}
	if r.name != "" {
		o.str("name", r.name)
	}
	if code == "" {
		o.str("decision", "forward")
	} else {
		o.str("decision", "refuse").str("code", code)
	}
	o.str("exposure", "E0").str("body_sha256", r.bodySHA)
	if r.approved != "" {
		o.str("approved", r.approved)
	}
	if r.approval != "" {
		o.str("approval", r.approval)
	}
	o.str("prev", sp.rprev)
	line := o.bytes()
	f, err := os.OpenFile(sp.cfg.ReceiptsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	sp.rprev = hmacHex(sp.cfg.ReceiptKey, line)
	sp.rn++
	sp.rlines = append(sp.rlines, string(line))
	return nil
}
