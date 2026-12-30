package swappoint

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

type Link struct {
	id       string // SHA-256 hex of the signing input
	signIn   string
	iss, sub string
	aud      string
	jti      string
	iat, exp int64
	depth    int64
	maxDepth int64
	cnf      *pubKey
	details  []*Detail
}

const thumbURN = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"

// unseen says whether a person looking at a card or a receipt would not see r:
// control, zero-width, bidi and tag characters (section 8).
func unseen(r rune) bool {
	return r <= 0x1f || r >= 0x7f && r <= 0x9f || r == 0x61c || r >= 0x200b && r <= 0x200f || r >= 0x2028 && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2069 || r == 0xfeff || r >= 0xe0000 && r <= 0xe007f
}

// isName says whether a sub or a jti can name a consumer on the approval card
// and in receipts: 1 to most characters, all of them seen. Cleaning such a name
// instead would make two consumers one.
func isName(s string, most int) bool {
	return s != "" && utf8.RuneCountInString(s) <= most && !strings.ContainsFunc(s, unseen)
}

// verifyChain verifies a grant chain against the anchor (section 5.4). It
// reads only the configuration, so it runs without the lock. Claims and header
// members the section does not name are ignored, as in any JWT, but for crit,
// nbf and exp, which say when a JWT must be refused.
func (sp *SwapPoint) verifyChain(grant string, now int64) ([]*Link, error) {
	if len(grant) > 16384 {
		return nil, errors.New("grant over 16384 bytes")
	}
	parts := strings.Split(grant, "~")
	if len(parts) > 5 || len(parts) == 0 {
		return nil, errors.New("grant has more than 5 links")
	}
	var links []*Link
	jtis := map[string]bool{}
	for i, p := range parts {
		j, err := parseJWS(p)
		if err != nil {
			return nil, fmt.Errorf("link %d: %v", i, err)
		}
		if j.typ() != "sti-grant+jwt" {
			return nil, fmt.Errorf("link %d: typ", i)
		}
		var signer *pubKey
		if i == 0 {
			if sp.cfg.Custodian == nil {
				return nil, errors.New("no trust anchor is configured")
			}
			signer = sp.cfg.Custodian
		} else {
			signer = links[i-1].cnf
		}
		if !j.verify(signer) {
			return nil, fmt.Errorf("link %d: signature", i)
		}
		c := j.claims
		l := &Link{id: sha256hex([]byte(j.signingInput)), signIn: j.signingInput}
		var ok bool
		if l.iss, ok = asStr(c["iss"]); !ok {
			return nil, fmt.Errorf("link %d: iss", i)
		}
		if l.sub, ok = asStr(c["sub"]); !ok || !isName(l.sub, 256) {
			return nil, fmt.Errorf("link %d: sub", i)
		}
		if l.aud, ok = asStr(c["aud"]); !ok || l.aud != sp.cfg.Audience {
			return nil, fmt.Errorf("link %d: aud", i)
		}
		if l.jti, ok = asStr(c["jti"]); !ok || !isName(l.jti, 128) || jtis[l.jti] {
			return nil, fmt.Errorf("link %d: jti", i)
		}
		jtis[l.jti] = true
		if l.iat, ok = asInt(c["iat"]); !ok {
			return nil, fmt.Errorf("link %d: iat", i)
		}
		if l.exp, ok = asInt(c["exp"]); !ok {
			return nil, fmt.Errorf("link %d: exp", i)
		}
		if l.exp-l.iat > 3600 || l.exp <= now || l.iat > now+60 || l.exp < l.iat || !j.inTime(now) {
			return nil, fmt.Errorf("link %d: lifetime", i)
		}
		if l.depth, ok = asInt(c["depth"]); !ok {
			return nil, fmt.Errorf("link %d: depth", i)
		}
		if l.maxDepth, ok = asInt(c["max_depth"]); !ok || l.maxDepth < 0 {
			return nil, fmt.Errorf("link %d: max_depth", i)
		}
		if l.depth > l.maxDepth {
			return nil, fmt.Errorf("link %d: depth above max_depth", i)
		}
		// kid is a label; any other member of cnf would bind the grant some
		// other way too (RFC 7800), which nothing here checks.
		cnf, ok := c["cnf"].(map[string]any)
		for m := range cnf {
			ok = ok && (m == "jwk" || m == "kid")
		}
		if !ok {
			return nil, fmt.Errorf("link %d: cnf", i)
		}
		if l.cnf, err = parseJWK(cnf["jwk"]); err != nil {
			return nil, fmt.Errorf("link %d: cnf.jwk", i)
		}
		ad, ok := c["authorization_details"].([]any)
		if !ok || len(ad) == 0 {
			return nil, fmt.Errorf("link %d: authorization_details", i)
		}
		for _, x := range ad {
			m, ok := x.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("link %d: detail", i)
			}
			d, err := parseDetail(m, false)
			if err != nil {
				return nil, fmt.Errorf("link %d: detail: %v", i, err)
			}
			l.details = append(l.details, d)
		}
		parV, hasPar := c["par"]
		if i == 0 {
			if l.iss != sp.cfg.CustodianID {
				return nil, errors.New("root iss")
			}
			if l.depth != 0 {
				return nil, errors.New("root depth")
			}
			if hasPar {
				return nil, errors.New("root has par")
			}
		} else {
			pa := links[i-1]
			if l.iss != thumbURN+pa.cnf.thumb {
				return nil, fmt.Errorf("link %d: iss is not the parent's key", i)
			}
			if s, ok := asStr(parV); !ok || s != sha256b64u([]byte(pa.signIn)) {
				return nil, fmt.Errorf("link %d: par", i)
			}
			if l.aud != pa.aud {
				return nil, fmt.Errorf("link %d: aud", i)
			}
			if l.iat < pa.iat || l.exp > pa.exp {
				return nil, fmt.Errorf("link %d: outlives or predates its parent", i)
			}
			if l.depth != pa.depth+1 || l.maxDepth != pa.maxDepth {
				return nil, fmt.Errorf("link %d: depth", i)
			}
			for _, d := range l.details {
				narrow := false
				for _, pd := range pa.details {
					if narrower(d, pd) {
						narrow = true
						break
					}
				}
				if !narrow {
					return nil, fmt.Errorf("link %d: a detail widens its parent", i)
				}
			}
		}
		links = append(links, l)
	}
	return links, nil
}

func subset(a, b []string) bool {
	set := map[string]bool{}
	for _, x := range b {
		set[x] = true
	}
	for _, x := range a {
		if !set[x] {
			return false
		}
	}
	return true
}

// pathCovers says whether scope p covers path x, by whole segments.
func pathCovers(p, x string) bool {
	if strings.HasSuffix(p, "/") {
		return strings.HasPrefix(x, p)
	}
	return x == p || strings.HasPrefix(x, p+"/")
}

// Deny paths (section 5.3) are compared the way an upstream might read the
// path: each segment percent-decoded (as UTF-8), cut at its first ';', with A
// to Z lowered. A '*' segment stands for any one segment. A segment that does
// not decode matches any segment of a deny path.
func denyPattern(p string) bool {
	if len(p) == 0 || len(p) > 1024 || p[0] != '/' || strings.Contains(p, "//") || strings.ContainsAny(p, "%;?#") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x21 || p[i] > 0x7e {
			return false
		}
	}
	for _, s := range strings.Split(p, "/") {
		if s == "." || s == ".." || (s != "*" && strings.Contains(s, "*")) {
			return false
		}
	}
	return true
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func segments(p string) []string {
	p, _, _ = strings.Cut(p, "?")
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// readSegment is a request segment as a deny path compares it; ok false when
// it does not decode.
func readSegment(s string) (string, bool) {
	d, err := url.PathUnescape(s)
	if err != nil || !utf8.ValidString(d) {
		return "", false
	}
	base, _, _ := strings.Cut(d, ";")
	return asciiLower(strings.TrimFunc(base, javaSpace)), true
}

// javaSpace is white space as Java's Character.isWhitespace has it: Spring
// MVC trimmed it from each segment and dropped a segment left
// empty (CVE-2016-5007), so /v1/tokens%20 and /v1/%20/tokens were /v1/tokens.
func javaSpace(r rune) bool {
	switch {
	case r >= '\t' && r <= '\r', r >= 0x1c && r <= 0x20, r == 0x1680, r >= 0x2000 && r <= 0x2006, r >= 0x2008 && r <= 0x200a,
		r == 0x2028, r == 0x2029, r == 0x205f, r == 0x3000:
		return true
	}
	return false
}

func denied(path string, deny []string) bool {
	if len(deny) == 0 {
		return false
	}
	var segs []string
	var ok []bool
	for _, r := range segments(path) {
		if s, k := readSegment(r); !k || s != "" { // a segment of white space only is dropped
			segs, ok = append(segs, s), append(ok, k)
		}
	}
	// The path is also read with its last segment cut at its first '.', when
	// something is left before it: a format suffix, which Rails routes to the
	// same action (/v1/tokens.json is /v1/tokens) and Spring MVC before 5.3
	// matched by default.
	var cut []string
	if n := len(segs); n > 0 && ok[n-1] {
		if i := strings.IndexByte(segs[n-1], '.'); i > 0 {
			if c := strings.TrimFunc(segs[n-1][:i], javaSpace); c != "" {
				cut = append(append([]string(nil), segs[:n-1]...), c)
			}
		}
	}
	match := func(pat, segs []string) bool {
		if len(pat) > len(segs) {
			return false
		}
		for i, q := range pat {
			if q != "*" && ok[i] && segs[i] != q {
				return false
			}
		}
		return true
	}
	for _, x := range deny {
		pat := segments(asciiLower(x))
		if match(pat, segs) || cut != nil && match(pat, cut) {
			return true
		}
	}
	return false
}

// denyCovers says whether deny path c denies at least what p denies.
func denyCovers(c, p string) bool {
	a, b := segments(asciiLower(c)), segments(asciiLower(p))
	if len(a) > len(b) {
		return false
	}
	for i, x := range a {
		if x != "*" && x != b[i] {
			return false
		}
	}
	return true
}

func narrower(c, p *Detail) bool {
	if c.Identifier != p.Identifier {
		return false
	}
	if !subset(c.Locations, p.Locations) {
		return false
	}
	if len(p.Actions) > 0 {
		if len(c.Actions) == 0 || !subset(c.Actions, p.Actions) {
			return false
		}
	}
	if len(p.Paths) > 0 {
		if len(c.Paths) == 0 {
			return false
		}
		for _, cp := range c.Paths {
			ok := false
			for _, pp := range p.Paths {
				if pathCovers(pp, cp) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
	}
	// A child denies at least what its parent denies; it may deny more.
	for _, pd := range p.DenyPaths {
		if !slices.ContainsFunc(c.DenyPaths, func(cd string) bool { return denyCovers(cd, pd) }) {
			return false
		}
	}
	if p.PerMinute >= 0 && (c.PerMinute < 0 || c.PerMinute > p.PerMinute) {
		return false
	}
	if p.Quota >= 0 && (c.Quota < 0 || c.Quota > p.Quota) {
		return false
	}
	if p.Hours != "" && (c.Hours != p.Hours || c.Tz != p.Tz) {
		return false
	}
	if c.Approval < p.Approval {
		return false
	}
	return true
}

// allows says whether a detail allows this origin, method and path.
func (d *Detail) allows(origin, method, path string) bool {
	return slices.Contains(d.Locations, origin) && (len(d.Actions) == 0 || slices.Contains(d.Actions, method)) &&
		(len(d.Paths) == 0 || d.coversPath(path)) && !denied(path, d.DenyPaths)
}

// coversPath says whether one of the detail's path scopes covers path.
func (d *Detail) coversPath(path string) bool {
	for _, p := range d.Paths {
		if pathCovers(p, path) {
			return true
		}
	}
	return false
}

type proofInput struct {
	proof  string
	method string
	htu    string // expected
	grant  string
	rqh    string // expected
}

// checkProof checks a DPoP proof against the leaf link (section 7.2) and
// returns its mark (see replayCache). It reads nothing that changes, so it runs
// without the lock; the caller checks the mark against the cache under it.
func checkProof(in proofInput, leaf *Link, now int64) (string, error) {
	j, err := parseJWS(in.proof)
	if err != nil {
		return "", err
	}
	if j.typ() != "dpop+jwt" {
		return "", errors.New("proof typ")
	}
	k, err := parseJWK(j.header["jwk"])
	if err != nil {
		return "", errors.New("proof jwk")
	}
	if k.thumb != leaf.cnf.thumb {
		return "", errors.New("proof is not by the leaf's key")
	}
	if !j.verify(leaf.cnf) {
		return "", errors.New("proof signature")
	}
	c := j.claims
	if s, _ := asStr(c["htm"]); s != in.method {
		return "", errors.New("htm")
	}
	htu, _ := asStr(c["htu"])
	if !sameHTU(htu, in.htu) {
		return "", errors.New("htu")
	}
	iat, ok := asNum(c["iat"])
	if !ok || iat > float64(now+60) || iat < float64(now-60) || !j.inTime(now) {
		return "", errors.New("proof iat")
	}
	jti, ok := asStr(c["jti"])
	if !ok || jti == "" || len(jti) > 128 {
		return "", errors.New("proof jti")
	}
	if s, _ := asStr(c["ath"]); s != sha256b64u([]byte(in.grant)) {
		return "", errors.New("ath")
	}
	if s, _ := asStr(c["rqh"]); s != in.rqh {
		return "", errors.New("rqh")
	}
	return sha256b64u([]byte(jti)), nil
}

// replayCache remembers proofs for 300 seconds, by the mark a receipt holds
// (section 9): base64url SHA-256 of the jti. Entries leave from the front of a
// queue in the order they came, so a check never walks them all.
type replayCache struct {
	seen map[string]int64
	q    []jtiAt
	head int
}

type jtiAt struct {
	jti string
	t   int64
}

func newReplayCache() *replayCache { return &replayCache{seen: map[string]int64{}} }

// use records jti at now. It is false when the jti was seen in the last 300 s.
func (rc *replayCache) use(jti string, now int64) bool {
	for rc.head < len(rc.q) && rc.q[rc.head].t <= now-300 {
		e := rc.q[rc.head]
		if t, ok := rc.seen[e.jti]; ok && t == e.t {
			delete(rc.seen, e.jti)
		}
		rc.q[rc.head] = jtiAt{}
		rc.head++
	}
	if rc.head > 4096 && rc.head*2 > len(rc.q) {
		rc.q = append([]jtiAt(nil), rc.q[rc.head:]...)
		rc.head = 0
	}
	if t, ok := rc.seen[jti]; ok && t > now-300 {
		return false
	}
	rc.seen[jti] = now
	rc.q = append(rc.q, jtiAt{jti, now})
	return true
}

// sameHTU compares scheme and host case-insensitively, the rest exactly.
func sameHTU(got, want string) bool {
	split := func(u string) (string, string, string, bool) {
		i := strings.Index(u, "://")
		if i < 0 {
			return "", "", "", false
		}
		rest := u[i+3:]
		j := strings.IndexByte(rest, '/')
		if j < 0 {
			return u[:i], rest, "", true
		}
		return u[:i], rest[:j], rest[j:], true
	}
	gs, gh, gp, ok1 := split(got)
	ws, wh, wp, ok2 := split(want)
	return ok1 && ok2 && strings.EqualFold(gs, ws) && strings.EqualFold(gh, wh) && gp == wp
}
