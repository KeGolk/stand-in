package swappoint

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type handleRec struct {
	key     *Key
	exp     int64 // ms; 0 for no limit
	rotated bool
}

type budget struct {
	times []int64 // ms, only for a rate
	used  int64
	exp   int64 // seconds: the link's exp, 0 for a key
}

type remembered struct {
	until int64 // ms
	uses  int64
}

// consumerName is the holder key behind a remote consumer's name: see claim.
type consumerName struct {
	holder string // the key's thumbprint
	root   bool   // the custodian gave the name, in a root grant
	until  int64
}

// passLife is the longest an approver's pass can live (section 8.2), in seconds.
const passLife = 4 * 3600

type SwapPoint struct {
	cfg        *Config
	roots      *x509.CertPool // real egress only (section 7.7)
	mu         sync.Mutex
	offsetMs   atomic.Int64 // the test clock's offset
	keys       map[string]*Key
	handles    map[string]*handleRec
	current    map[string]string
	currentExp map[string]int64
	scrub      atomic.Pointer[Scrubber]
	scrubMu    sync.Mutex // held while a mint changes a key's value or retired list and rebuilds the scrubber

	revoked      map[string]bool
	devices      []*pubKey
	hadDevices   bool
	stmtSeq      map[string]int64
	proofs       *replayCache
	approvalJTIs map[string]int64 // jti to exp
	remember     map[string]*remembered
	budgets      map[string]*budget
	pending      map[string]bool // root grant (or local) and key with a card waiting
	names        map[string]*consumerName
	decisions    int64

	// Receipts: one append-mode handle, the offset of every line for
	// exports, and the head. The lines themselves stay on disk.
	rmu       sync.Mutex
	rf        *os.File
	rfi       os.FileInfo
	roffs     []int64
	rsize     int64
	rn        int64
	rprev     string
	exportKey *privKey
}

func newSwapPoint(cfg *Config) (*SwapPoint, error) {
	sp := &SwapPoint{
		cfg: cfg, keys: map[string]*Key{}, handles: map[string]*handleRec{}, current: map[string]string{},
		currentExp: map[string]int64{}, revoked: map[string]bool{}, stmtSeq: map[string]int64{},
		proofs: newReplayCache(), approvalJTIs: map[string]int64{}, remember: map[string]*remembered{},
		budgets: map[string]*budget{}, pending: map[string]bool{}, names: map[string]*consumerName{}, rprev: "start",
	}
	if cfg.Upstream == "" {
		roots, err := egressReady()
		if err != nil {
			return nil, err
		}
		sp.roots = roots
	}
	for _, k := range cfg.Keys {
		// A minted site's value goes to its token endpoint, not in the header;
		// the mint policy checks the kinds that put it in one.
		if !k.Site.isQuery() && k.Site.Mint == nil {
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
	sp.scrub.Store(newScrubber(cfg.Keys))
	var err error
	if sp.exportKey, err = newPrivKey(); err != nil {
		return nil, err
	}
	if err := sp.openReceipts(); err != nil {
		return nil, err
	}
	return sp, nil
}

// closeReceipts syncs and closes the receipt log; later writes find it
// closed and fail, as a full disk would.
func (sp *SwapPoint) closeReceipts() {
	sp.rmu.Lock()
	defer sp.rmu.Unlock()
	if sp.rf != nil {
		sp.rf.Sync()
		sp.rf.Close()
	}
}

// openReceipts opens the receipt log for appending and reads the lines it
// already holds, for the count, the last link and the line offsets. Every
// line must hold its chain (its prev and n), and the head, when the config
// gives one, must match: a log that does not verify stops the start, since
// the key quotas rebuilt from it here could otherwise be reset by deleting
// lines. What a swap point was told and has used is in it and outlives a
// restart (section 9): see recall.
func (sp *SwapPoint) openReceipts() error {
	f, err := os.OpenFile(sp.cfg.ReceiptsPath, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		return errors.New("cannot open the receipts file")
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return errors.New("cannot stat the receipts file")
	}
	br := bufio.NewReaderSize(io.NewSectionReader(f, 0, fi.Size()), 1<<16)
	var off int64
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			l := bytes.TrimSuffix(line, []byte("\n"))
			if len(l) > 0 {
				var e logLine
				if json.Unmarshal(l, &e) != nil || e.Prev != sp.rprev || (e.N != nil && *e.N != sp.rn) {
					f.Close()
					return fmt.Errorf("the receipt log does not verify at line %d", sp.rn)
				}
				sp.recall(&e)
				sp.roffs = append(sp.roffs, off)
				sp.rprev = hmacHex(sp.cfg.ReceiptKey, l)
				sp.rn++
			}
			off += int64(len(line))
		}
		if err != nil {
			break
		}
	}
	if h := sp.cfg.ReceiptsHead; h != nil && (h.count != sp.rn || h.last != sp.rprev) {
		f.Close()
		return fmt.Errorf("the receipt log does not verify at line %d", min(h.count, sp.rn))
	}
	sp.rf, sp.rfi, sp.rsize = f, fi, off
	return nil
}

// logLine is what a start reads of a receipt line.
type logLine struct {
	N         *int64 `json:"n"`
	TS        string `json:"ts"`
	Prev      string `json:"prev"`
	Decision  string `json:"decision"`
	Name      string `json:"name"`
	Statement string `json:"statement"`
	Approval  string `json:"approval"`
	Proof     string `json:"proof"`
}

// recall takes from one line of the log what outlives a restart: one against
// the key's quota for a forward, a statement the custodian made, and an
// approval or a proof that could still be fresh, which is used up.
func (sp *SwapPoint) recall(e *logLine) {
	if k := sp.keys[e.Name]; e.Decision == "forward" && k != nil && k.Policy.Quota >= 0 {
		sp.budget("key:"+e.Name, 0).used++
	}
	if sp.proofs == nil {
		return // the run binding: no custodian, no approvals, no proofs
	}
	if e.Decision == "statement" {
		// One that is not by this custodian, or not for this swap point, does
		// not count.
		if st, err := sp.readStatement(e.Statement); err == nil {
			sp.take(st)
		}
	}
	now := sp.now()
	if e.Approval != "" {
		if j, err := parseJWS(e.Approval); err == nil {
			jti, _ := asStr(j.claims["jti"])
			if exp, ok := asInt(j.claims["exp"]); ok && jti != "" && exp > now {
				sp.useApprovalJTI(jti, exp, now)
			}
		}
	}
	if e.Proof != "" {
		if at, err := time.Parse(time.RFC3339, e.TS); err == nil && at.Unix() > now-300 {
			sp.proofs.use(e.Proof, min(at.Unix(), now))
		}
	}
}

func (sp *SwapPoint) nowMs() int64 { return time.Now().UnixMilli() + sp.offsetMs.Load() }
func (sp *SwapPoint) now() int64   { return floorDiv(sp.nowMs(), 1000) }

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

// issue gives a key a new current handle. Caller holds mu (or is the constructor).
func (sp *SwapPoint) issue(k *Key, nowMs int64) string {
	h := mintHandle(k.Name)
	var exp int64
	if sp.cfg.HandleTTL > 0 {
		exp = nowMs + sp.cfg.HandleTTL*1000
	}
	sp.handles[h] = &handleRec{key: k, exp: exp}
	sp.current[k.Name] = h
	sp.currentExp[k.Name] = exp
	return h
}

// mintFor rotates a key's handle; the old one stops at once.
func (sp *SwapPoint) mintFor(k *Key) string {
	if old, ok := sp.current[k.Name]; ok {
		sp.handles[old].rotated = true
	}
	return sp.issue(k, sp.nowMs())
}

// renewExpired gives every key whose handle expired a new one. The expired
// handle stays known, so it answers `expired`. Caller holds mu.
func (sp *SwapPoint) renewExpired() {
	now := sp.nowMs()
	for _, k := range sp.cfg.Keys {
		if e := sp.currentExp[k.Name]; e > 0 && now >= e {
			sp.issue(k, now)
		}
	}
}

// handle routes one request. It returns false when the connection must close.
func (sp *SwapPoint) handle(req *Request, bw *bufio.Writer) bool {
	path, _, _ := strings.Cut(req.Target, "?")
	// Origin-form targets only (RFC 9112 3.2.1): another form names its own
	// destination, and gets 404 below. A relay's requests each carry a proof for
	// its public URL, which no web page can make.
	if !sp.cfg.Relay && strings.HasPrefix(req.Target, "/") && !sp.forItself(req) {
		writeFull(bw, req, 403, []Header{{"Content-Type", "text/plain"}}, []byte(notOwn))
		return true
	}
	switch {
	case path == "/.well-known/stand-in":
		if sp.cfg.Relay {
			names, ref := sp.relayManifestProof(req)
			if ref != nil {
				writeRefusal(bw, req, ref)
				return true
			}
			jsonResp(bw, req, 200, sp.manifest(names))
			return true
		}
		if req.Method != "GET" && req.Method != "HEAD" {
			writeFull(bw, req, 405, []Header{{"Allow", "GET, HEAD"}}, nil)
			return true
		}
		jsonResp(bw, req, 200, sp.manifest(nil))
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
	case routable(req.Target):
		return sp.route(req, bw)
	}
	writeFull(bw, req, 404, nil, nil)
	return true
}

// relayManifestProof checks what a relay needs before it shows its manifest
// (section 6): a grant and a DPoP proof for GET {audience}/.well-known/stand-in
// with an empty body. It returns the key names the leaf grant's details name.
func (sp *SwapPoint) relayManifestProof(req *Request) (map[string]bool, *refusal) {
	no := refuse("consumer-proof", "a relay shows its manifest only with a grant and a DPoP proof for it")
	grant, ng := req.get("STI-Grant")
	proof, np := req.get("DPoP")
	if req.Method != "GET" || len(req.Body) > 0 || ng != 1 || np != 1 {
		return nil, no
	}
	now := sp.now()
	links, err := sp.verifyChain(grant, now)
	if err != nil {
		sp.debugf("manifest grant: %v", err)
		return nil, no
	}
	audPath := ""
	if _, after, ok := strings.Cut(sp.cfg.Audience, "://"); ok {
		if i := strings.IndexByte(after, '/'); i >= 0 {
			audPath = after[i:]
		}
	}
	path, _, _ := strings.Cut(req.Target, "?")
	ct, _ := req.get("Content-Type")
	in := proofInput{proof: proof, method: "GET", htu: sp.cfg.Audience + path, grant: grant,
		rqh: sha256b64u([]byte(jsArray("GET", audPath+req.Target, sha256hex(nil), latin1(fieldText(ct)))))}
	leaf := links[len(links)-1]
	jti, err := checkProof(in, leaf, now)
	if err != nil {
		sp.debugf("manifest proof: %v", err)
		return nil, no
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	for _, l := range links {
		if sp.revoked[l.jti] {
			return nil, no
		}
	}
	if !sp.proofs.use(jti, now) {
		return nil, no
	}
	names := map[string]bool{}
	for _, d := range leaf.details {
		names[d.Identifier] = true
	}
	return names, nil
}

func (sp *SwapPoint) keyObject(k *Key) []byte {
	o := newObj().str("name", k.Name).str("handle", sp.current[k.Name]).raw("locations", strArrayJSON(k.Policy.Locations)).
		raw("site", k.Site.json())
	o.raw("actions", strArrayJSON(k.Policy.Actions))
	o.raw("paths", strArrayJSON(k.Policy.Paths))
	if len(k.Policy.DenyPaths) > 0 {
		o.raw("deny_paths", strArrayJSON(k.Policy.DenyPaths))
	}
	if len(k.Fields) > 0 {
		o.raw("withhold_fields", strArrayJSON(k.Fields))
	}
	if k.PassBody {
		o.str("body_handles", "pass")
	}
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

// keyObjects renews expired handles and lists the key objects, only those
// in names when names is not nil.
func (sp *SwapPoint) keyObjects(names map[string]bool) [][]byte {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	sp.renewExpired()
	var out [][]byte
	for _, k := range sp.cfg.Keys {
		if names == nil || names[k.Name] {
			out = append(out, sp.keyObject(k))
		}
	}
	return out
}

func keyList(objs [][]byte) []byte {
	return append(append([]byte("["), bytes.Join(objs, []byte(","))...), ']')
}

func (sp *SwapPoint) manifest(names map[string]bool) []byte {
	objs := sp.keyObjects(names)
	return newObj().str("stand_in", "1.0").str("audience", sp.cfg.Audience).
		raw("receipt_jwk", sp.exportKey.pub.jwkJSON()).num("max_body", sp.cfg.MaxBody).raw("keys", keyList(objs)).bytes()
}

func problem(code string, status int, detail string) []byte {
	return newObj().str("type", "tag:ivanm.dev,2026-03:stand-in:refusal:"+code).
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
	"consumer-proof": 401, "encoded-body": 415, "too-large": 413, "approval-denied": 403, "approval-timeout": 403,
	"audit-failed": 503, "upstream": 502, "bad-statement": 400, "bad-request": 400,
	// 7.4: for a store behind the device's lock; this implementation has none.
	"locked": 423,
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
		h = append(h, Header{"Retry-After", strconv.FormatInt(ra, 10)})
	}
	writeFull(bw, req, st, h, problem(r.code, st, r.detail))
}

// stmt is a custodian statement (section 5.5) by this custodian, for this swap
// point, with nothing in it this does not know.
type stmt struct {
	typ      string
	iat, seq int64
	revoked  []string
	devices  []*pubKey
}

// readStatement checks everything about a statement but its time and its place
// in the order. Closed world: a claim or a device member it does not know
// refuses it (section 13).
func (sp *SwapPoint) readStatement(tok string) (*stmt, error) {
	j, err := parseJWS(tok)
	if err != nil || sp.cfg.Custodian == nil {
		return nil, errors.New("not an ES256 compact JWS, or no trust anchor")
	}
	if !j.verify(sp.cfg.Custodian) {
		return nil, errors.New("not signed by the trust anchor")
	}
	member := map[string]string{"sti-revocation+jwt": "revoked", "sti-devices+jwt": "devices"}[j.typ()]
	if member == "" {
		return nil, errors.New("unknown statement type")
	}
	c := j.claims
	for k := range c {
		if k != "iss" && k != "aud" && k != "iat" && k != "seq" && k != member {
			return nil, errors.New("unknown claim " + k)
		}
	}
	if s, _ := asStr(c["iss"]); s != sp.cfg.CustodianID {
		return nil, errors.New("iss is not the custodian")
	}
	if s, _ := asStr(c["aud"]); s != sp.cfg.Audience {
		return nil, errors.New("aud is not this swap point")
	}
	st := &stmt{typ: j.typ()}
	var ok1, ok2 bool
	st.iat, ok1 = asInt(c["iat"])
	st.seq, ok2 = asInt(c["seq"])
	if !ok1 || !ok2 {
		return nil, errors.New("iat and seq are whole numbers")
	}
	if member == "revoked" {
		l, ok := asStrList(c["revoked"])
		if !ok {
			return nil, errors.New("revoked is not a list of strings")
		}
		st.revoked = l
		return st, nil
	}
	a, ok := c["devices"].([]any)
	if !ok {
		return nil, errors.New("devices is not a list")
	}
	for _, x := range a {
		m, ok := x.(map[string]any)
		if !ok {
			return nil, errors.New("a device is not an object")
		}
		for k := range m {
			if k != "name" && k != "jwk" {
				return nil, errors.New("unknown device member " + k)
			}
		}
		if _, ok := asStr(m["name"]); !ok {
			return nil, errors.New("a device has no name")
		}
		pk, err := parseJWK(m["jwk"])
		if err != nil {
			return nil, errors.New("a device key is not a P-256 public key")
		}
		st.devices = append(st.devices, pk)
	}
	return st, nil
}

// take puts a statement into force. A device list also forgets the remembered
// approvals: the device that gave one may be the one taken away. Caller holds
// mu (or is the constructor).
func (sp *SwapPoint) take(st *stmt) {
	for _, x := range st.revoked {
		sp.revoked[x] = true
	}
	if st.typ == "sti-devices+jwt" {
		sp.devices = st.devices
		sp.hadDevices = true
		clear(sp.remember)
	}
	sp.stmtSeq[st.typ] = st.seq
}

// statement takes a custodian statement (section 5.5). It is a line of the
// log, on the disk, before it counts, so a restart finds it there.
func (sp *SwapPoint) statement(req *Request, bw *bufio.Writer) {
	bad := func(why string) {
		writeRefusal(bw, req, &refusal{code: "bad-statement", detail: why})
	}
	tok := strings.TrimSpace(string(req.Body))
	st, err := sp.readStatement(tok)
	if err != nil {
		bad(err.Error())
		return
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if now := sp.now(); st.iat > now+300 || st.iat < now-300 {
		bad("iat is not within 300 seconds")
		return
	}
	if last, had := sp.stmtSeq[st.typ]; had && st.seq <= last {
		bad("seq is not above the last one taken")
		return
	}
	if err := sp.appendLine(true, func(o *jobj) { o.str("decision", "statement").str("statement", tok) }); err != nil {
		writeRefusal(bw, req, refuse("audit-failed", "the statement could not be written down, so it was not taken; send it again"))
		return
	}
	sp.take(st)
	jsonResp(bw, req, 200, newObj().str("taken", st.typ).bytes())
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
		sp.offsetMs.Store(ms - time.Now().UnixMilli())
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
		lines, err := sp.receiptLines(from, to, ok1 && ok2)
		if err != nil {
			jsonResp(bw, req, 400, newObj().str("error", err.Error()).bytes())
			return
		}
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
	bodySHA, approved, approval, pass  string
	proof                              string // the mark of the proof taken
	bodyHandles                        int
	n                                  int64 // set when written
}

// writeReceipt writes a decision's line. What an agent or a grant wrote is
// cleaned of values first (section 9), and a host that is no host name is cut
// only then: a cut before could leave most of one.
func (sp *SwapPoint) writeReceipt(r *rcpt, code string) error {
	sc := sp.scrub.Load()
	method, host, path, consumer := sc.receiptText(r.method), sc.receiptText(r.host), sc.receiptText(r.path), sc.receiptText(r.consumer)
	// http_request raises a method to upper case, so a value typed there is one
	// in any case.
	if len(r.method) > 7 && !sc.nameClean(r.method) {
		method = receiptWithheld
	}
	if len(host) > 255 {
		host = strings.ToValidUTF8(host[:255], "")
	}
	return sp.writeLine(func(o *jobj) {
		r.n = sp.rn
		o.str("method", method).str("host", host).str("path", path)
		if consumer != "" {
			o.str("consumer", consumer)
		}
		if r.proof != "" {
			o.str("proof", r.proof)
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
		if code == "" && r.bodyHandles > 0 {
			o.num("body_handles", int64(r.bodyHandles))
		}
		if r.approved != "" {
			o.str("approved", r.approved)
		}
		if r.approval != "" {
			o.str("approval", r.approval)
		}
		if r.pass != "" {
			o.str("pass", r.pass)
		}
	})
}

// writeLine appends one receipt line: v, n and ts, what fill adds, and the
// link to the line before. fill runs with the log locked, sp.rn the line's n.
func (sp *SwapPoint) writeLine(fill func(o *jobj)) error { return sp.appendLine(false, fill) }

// appendLine is writeLine for a line that may have to reach the disk whatever
// the log does for the others (a custodian's statement, section 5.5).
func (sp *SwapPoint) appendLine(sync bool, fill func(o *jobj)) error {
	sp.rmu.Lock()
	defer sp.rmu.Unlock()
	o := newObj().str("v", "sti1").num("n", sp.rn).
		str("ts", time.UnixMilli(sp.nowMs()).UTC().Format("2006-01-02T15:04:05.000Z"))
	fill(o)
	line := o.str("prev", sp.rprev).bytes()
	// The log must still be the file at the path: one that was moved or
	// deleted would take receipts no one reads, so that is a failed write.
	if fi, err := os.Stat(sp.cfg.ReceiptsPath); err != nil || !os.SameFile(fi, sp.rfi) {
		return errors.New("the receipts file is gone or was replaced")
	}
	if _, err := sp.rf.Write(append(line, '\n')); err != nil {
		_ = sp.rf.Truncate(sp.rsize)
		return err
	}
	// A relay's receipts reach the disk before the request leaves (section 9).
	if sync || sp.cfg.Relay || sp.cfg.SyncReceipts {
		if err := sp.rf.Sync(); err != nil {
			_ = sp.rf.Truncate(sp.rsize)
			return err
		}
	}
	sp.roffs = append(sp.roffs, sp.rsize)
	sp.rsize += int64(len(line)) + 1
	sp.rprev = hmacHex(sp.cfg.ReceiptKey, line)
	sp.rn++
	return nil
}

// writeNotice adds the line after a response (section 9): what the scrub met
// in the answer to forward receipt d.rn. Not a decision: it counts against no
// quota. Nothing is written for a clean response.
func (sp *SwapPoint) writeNotice(d *dec, fd found) {
	var notices []string
	if fd.value {
		notices = append(notices, "value-reflected")
	}
	if fd.credential {
		notices = append(notices, "credential-withheld")
	}
	if fd.withheld {
		notices = append(notices, "body-withheld")
	}
	if len(notices) == 0 {
		return
	}
	_ = sp.writeLine(func(o *jobj) {
		o.str("decision", "notice").num("of", d.rn)
		if d.key != nil {
			o.str("name", d.key.Name)
		} else {
			o.raw("name", []byte("null"))
		}
		o.raw("notices", strArrayJSON(notices))
	})
}

// receiptLines reads lines from to to (both included) back from the log.
func (sp *SwapPoint) receiptLines(from, to int64, ok bool) ([]string, error) {
	sp.rmu.Lock()
	defer sp.rmu.Unlock()
	if !ok || from < 0 || to < from || to >= sp.rn {
		return nil, errors.New("from and to must name written lines")
	}
	end := sp.rsize
	if to+1 < int64(len(sp.roffs)) {
		end = sp.roffs[to+1]
	}
	buf := make([]byte, end-sp.roffs[from])
	if _, err := sp.rf.ReadAt(buf, sp.roffs[from]); err != nil {
		return nil, errors.New("the receipts file could not be read")
	}
	lines := strings.Split(strings.TrimSuffix(string(buf), "\n"), "\n")
	if int64(len(lines)) != to-from+1 {
		return nil, errors.New("the receipts file does not hold those lines")
	}
	return lines, nil
}
