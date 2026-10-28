package main

import (
	"bufio"
	"bytes"
	"net"
	"regexp"
	"strings"
	"time"
)

type dec struct {
	req       *Request
	method    string
	host      string // normalised once step 1 passes
	rest      string // {target}
	pathPart  string
	query     string // without '?'
	hasQuery  bool
	bodySHA   string
	consumer  string
	remote    bool
	links     []*Link
	key       *Key
	handle    string
	hdrIdx    int // header holding the handle, -1 for the target
	tpos      int // handle position in rest
	qStart    int // query-site parameter bounds in rest
	qEnd      int
	approved  string
	approval  string
	agentSays *string
}

func (d *dec) receipt() *rcpt {
	r := &rcpt{method: d.method, host: d.host, path: d.rest, consumer: d.consumer, bodySHA: d.bodySHA,
		approved: d.approved, approval: d.approval}
	if d.key != nil {
		r.name = d.key.Name
	}
	return r
}

func refuse(code, detail string) *refusal { return &refusal{code: code, detail: detail} }

// splitTarget splits "/{host}{target}". The host ends at the first '/' or '?'.
func splitTarget(t string) (string, string) {
	s := t[1:]
	i := strings.IndexAny(s, "/?")
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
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
				b.WriteString("%" + strings.ToUpper(string("0123456789abcdef"[c>>4])+string("0123456789abcdef"[c&15])))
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
			b.WriteString("%" + strings.ToUpper(string("0123456789abcdef"[c>>4])+string("0123456789abcdef"[c&15])))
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
	again := whatwgPath(p)
	if hasQ {
		again += "?" + whatwgQuery(q)
	}
	return again == rest
}

func plainPath(p string) bool {
	l := strings.ToLower(p)
	for _, bad := range []string{"%2e", "%2f", "%5c", "%25", "//"} {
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

// phpName reads a field name the way PHP does (section 7.4 step 7).
func phpName(n string, decode bool) string {
	if decode {
		n = fullyDecode(n, true)
	}
	n = strings.TrimLeft(n, " ")
	if i := strings.IndexByte(n, '['); i >= 0 && strings.IndexByte(n[i:], ']') >= 0 {
		n = n[:i]
	}
	n = strings.NewReplacer(" ", "_", ".", "_", "[", "_").Replace(n)
	return strings.ToLower(n)
}

func formHasMethod(s string) bool {
	for _, p := range strings.Split(s, "&") {
		name, _, _ := strings.Cut(p, "=")
		if phpName(name, true) == "_method" {
			return true
		}
	}
	return false
}

var multipartNameRe = regexp.MustCompile(`(?i)name\s*=\s*(?:"([^"]*)"|([^;\s]+))`)

func multipartHasMethod(b []byte) bool {
	for _, m := range multipartNameRe.FindAllSubmatch(b, -1) {
		n := string(m[1])
		if n == "" {
			n = string(m[2])
		}
		if phpName(n, true) == "_method" {
			return true
		}
	}
	return false
}

func jsonHasMethod(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if strings.ToLower(k) == "_method" || phpName(k, false) == "_method" || jsonHasMethod(x) {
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

func bodyHasMethod(b []byte) bool {
	if formHasMethod(string(b)) || multipartHasMethod(b) {
		return true
	}
	if v, err := parseAny(b); err == nil && jsonHasMethod(v) {
		return true
	}
	return false
}

func methodOverride(req *Request, query string) bool {
	for _, h := range req.Headers {
		n := strings.ToLower(h.Name)
		if strings.Contains(n, "method") && n != "access-control-request-method" {
			return true
		}
	}
	if query != "" && formHasMethod(query) {
		return true
	}
	if len(req.Body) > 0 {
		if bodyHasMethod(req.Body) {
			return true
		}
		if bytes.IndexByte(req.Body, 0) >= 0 && bodyHasMethod(bytes.ReplaceAll(req.Body, []byte{0}, nil)) {
			return true
		}
	}
	return false
}

// encodedBody is the first check of step 7: the body must be what the checks read.
func encodedBody(req *Request) bool {
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "Content-Encoding") {
			for _, c := range strings.Split(h.Value, ",") {
				if c = strings.ToLower(strings.TrimSpace(c)); c != "" && c != "identity" {
					return true
				}
			}
		}
		if strings.EqualFold(h.Name, "Content-Type") {
			for _, part := range strings.Split(h.Value, ";")[1:] {
				k, v, _ := strings.Cut(part, "=")
				if strings.ToLower(strings.TrimSpace(k)) == "charset" {
					v = strings.ToLower(strings.Trim(strings.TrimSpace(v), `"`))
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

// decide runs steps 1 to 8 under the lock. It returns the approval mode the
// request needs (0 none) or a refusal.
func (sp *SwapPoint) decide(d *dec) (int, *refusal) {
	req := d.req
	now := sp.now()
	nowMs := sp.nowMs()

	// 1. Host.
	rawHost, rest := splitTarget(req.Target)
	d.host, d.rest = rawHost, rest
	h, ok := normHost(rawHost)
	if !ok {
		return 0, refuse("bad-host", "the host is not a plain host name")
	}
	d.host = h
	// 2. Target and binding.
	if rest == "" {
		rest = "/"
		d.rest = rest
	}
	if !exactTarget(rest) {
		return 0, refuse("path-not-plain", "the target is not exact")
	}
	d.pathPart, d.query, d.hasQuery = strings.Cut(rest, "?")
	if !sp.hostBound(h) {
		return 0, refuse("host-not-bound", h+" is not bound to any key")
	}
	// 3. Where the handles are.
	if len(findHandles(string(req.Body))) > 0 {
		return 0, refuse("handle-outside-site", "a handle is in the body")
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
	}
	for _, m := range findHandles(rest) {
		fs = append(fs, found{rest[m.start:m.end], -1, m.start})
	}
	if len(fs) > 1 {
		return 0, refuse("one-handle", "more than one handle in the headers and target")
	}
	if len(fs) == 1 && fs[0].hdr == -1 {
		if fs[0].pos < len(d.pathPart) {
			return 0, refuse("handle-outside-site", "a handle is in the path")
		}
		rec := sp.handles[fs[0].h]
		if rec == nil || !rec.key.Site.isQuery() || !handleCheckOK(fs[0].h) {
			return 0, refuse("handle-outside-site", "a handle in the query that is not a query-site handle")
		}
	}
	// 4. Remote.
	grant, ng := req.get("STI-Grant")
	if ng > 0 || sp.cfg.Relay {
		d.remote = true
		if ng != 1 {
			return 0, refuse("consumer-proof", "a grant and a DPoP proof are required")
		}
		proof, np := req.get("DPoP")
		if np != 1 {
			return 0, refuse("consumer-proof", "one DPoP proof is required")
		}
		links, err := sp.verifyChain(grant, now)
		if err != nil {
			debugf("grant: %v", err)
			return 0, refuse("consumer-proof", "the grant does not verify")
		}
		for _, l := range links {
			if sp.revoked[l.jti] {
				return 0, refuse("consumer-proof", "the grant holds a revoked link")
			}
		}
		ct, _ := req.get("Content-Type")
		in := proofInput{
			proof:  proof,
			method: req.Method,
			htu:    sp.cfg.PublicURL + "/" + h + d.pathPart,
			grant:  grant,
			rqh:    sha256b64u([]byte(jsArray(req.Method, "/"+h+rest, d.bodySHA, strings.ToLower(strings.TrimSpace(ct))))),
		}
		leaf := links[len(links)-1]
		if err := sp.verifyProof(in, leaf, now); err != nil {
			debugf("proof: %v", err)
			return 0, refuse("consumer-proof", "the DPoP proof does not verify")
		}
		d.links = links
		d.consumer = "grant:" + leaf.sub + ":" + leaf.jti
	} else {
		d.consumer = "local"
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
	d.key, d.handle, d.hdrIdx, d.tpos = k, f.h, f.hdr, f.pos
	if rec.exp > 0 && nowMs >= rec.exp {
		return 0, refuse("expired", "the handle expired; read the manifest again")
	}
	if k.Site.isQuery() {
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
			if f.pos >= start && f.pos < end {
				if p == want {
					matched = true
					d.qStart, d.qEnd = start, end
				}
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
	inLoc := false
	for _, l := range k.Policy.Locations {
		if l == origin {
			inLoc = true
		}
	}
	if !inLoc {
		return 0, refuse("not-bound-here", "the key is not bound to "+h)
	}
	if k.HasExp && now >= k.Exp {
		return 0, refuse("expired", "the key expired")
	}
	// 6. Scope.
	pol := k.Policy
	if len(pol.Paths) > 0 || d.remote {
		if !plainPath(d.pathPart) {
			return 0, refuse("path-not-plain", "the path is not plain")
		}
	}
	if len(pol.Actions) > 0 {
		ok := false
		for _, a := range pol.Actions {
			if a == req.Method {
				ok = true
			}
		}
		if !ok {
			return 0, refuse("out-of-scope", "the key does not allow "+req.Method)
		}
	}
	// 7. Body encoding, method override, paths, grant links.
	if encodedBody(req) {
		return 0, refuse("encoded-body", "send the body uncompressed, in UTF-8")
	}
	if methodOverride(req, d.query) {
		return 0, refuse("method-override", "a method override is not allowed with a handle")
	}
	if len(pol.Paths) > 0 {
		ok := false
		for _, p := range pol.Paths {
			if pathCovers(p, d.pathPart) {
				ok = true
			}
		}
		if !ok {
			return 0, refuse("out-of-scope", "the key does not allow this path")
		}
	}
	type ent struct {
		id string
		d  *Detail
	}
	ents := []ent{{"key:" + k.Name, pol}}
	mode := pol.Approval
	for _, l := range d.links {
		any := false
		for i, det := range l.details {
			if det.Identifier == k.Name && det.allows(origin, req.Method, d.pathPart) {
				any = true
				ents = append(ents, ent{"link:" + l.id + ":" + itoa(int64(i)), det})
				if det.Approval > mode {
					mode = det.Approval
				}
			}
		}
		if !any {
			return 0, refuse("out-of-grant", "a link of the grant does not allow this request")
		}
	}
	// 8. Limits, checked together and charged together.
	hour := time.UnixMilli(nowMs).Local().Hour()
	for _, e := range ents {
		if e.d.Hours != "" && !inHours(hour, e.d.hs, e.d.he) {
			return 0, refuse("outside-hours", "outside the key's hours")
		}
	}
	for _, e := range ents {
		if e.d.PerMinute >= 0 {
			b := sp.budget(e.id)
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
	}
	for _, e := range ents {
		if e.d.Quota >= 0 && sp.budget(e.id).used >= e.d.Quota {
			r := refuse("quota", "the quota is spent")
			r.retryAfter = 3600
			return 0, r
		}
	}
	for _, e := range ents {
		if e.d.PerMinute >= 0 || e.d.Quota >= 0 {
			b := sp.budget(e.id)
			b.times = append(b.times, nowMs)
			b.used++
		}
	}
	// 9 needs the approver; the caller does it without the lock.
	if mode == 2 || mode == 1 && !isRead(req.Method) {
		return mode, nil
	}
	return 0, nil
}

func (sp *SwapPoint) budget(id string) *budget {
	b := sp.budgets[id]
	if b == nil {
		b = &budget{}
		sp.budgets[id] = b
	}
	return b
}

func (sp *SwapPoint) route(req *Request, bw *bufio.Writer, conn net.Conn) bool {
	d := &dec{req: req, method: req.Method, bodySHA: sha256hex(req.Body), hdrIdx: -1}
	sp.mu.Lock()
	mode, ref := sp.decide(d)
	sp.mu.Unlock()
	if ref == nil && mode > 0 {
		ref = sp.approve(d)
	}
	if ref != nil {
		debugf("refused %s: %s", ref.code, ref.detail)
		sp.writeReceipt(d.receipt(), ref.code)
		writeRefusal(bw, req, ref)
		return true
	}
	if err := sp.writeReceipt(d.receipt(), ""); err != nil {
		writeRefusal(bw, req, refuse("audit-failed", "the receipt could not be written; nothing was sent"))
		return true
	}
	return sp.forward(d, bw, conn)
}
