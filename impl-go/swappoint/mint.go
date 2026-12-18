package swappoint

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Minted sites (section 5.2): the key's value is long-lived (a refresh token,
// a client secret, a private key, a token that may only make tokens), and what
// goes upstream is a short-lived token minted with it at the key's token URL.
// The minted token is kept in memory only and scrubbed like the value.

type MintSite struct {
	Kind      string
	TokenURL  string
	Host      string // the token URL's host, with its port when it has one
	Target    string // the token URL's path and query
	ClientID  string
	HasClient bool
	Body      string
	HasBody   bool
	Audience  string // the assertion's aud when the policy names one (oauth_jwt_bearer only)
	Subject   string // the assertion's sub when the policy names one (oauth_jwt_bearer only)
}

const (
	mintMargin  = 60 // a token valid for less than this many more seconds is minted again
	mintTimeout = 15 * time.Second
	mintMaxBody = 64 << 10
	mintMaxLife = 86400
)

var (
	mintKinds   = map[string]bool{"oauth_refresh": true, "oauth_client_credentials": true, "oauth_jwt_bearer": true, "github_app": true, "cloudflare_child": true}
	needsClient = map[string]bool{"oauth_client_credentials": true, "oauth_jwt_bearer": true, "github_app": true}
)

// parseMint checks a site's mint member, all but what needs the value.
func parseMint(v any) (*MintSite, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("bad mint")
	}
	for k := range m {
		switch k {
		case "kind", "token_url", "client_id", "body", "audience", "subject":
		default:
			return nil, errors.New("bad mint")
		}
	}
	mt := &MintSite{}
	if mt.Kind, ok = asStr(m["kind"]); !ok || !mintKinds[mt.Kind] {
		return nil, errors.New("unknown mint kind")
	}
	u, _ := asStr(m["token_url"])
	host, target, ok := tokenURL(u)
	if !ok {
		return nil, errors.New("token_url is an https URL, written as the URL parser writes it")
	}
	mt.TokenURL, mt.Host, mt.Target = u, host, target
	if c, has := m["client_id"]; has {
		s, ok := asStr(c)
		if !ok || len(s) < 1 || len(s) > 256 || !printable(s) {
			return nil, errors.New("client_id is 1 to 256 printable ASCII characters")
		}
		mt.ClientID, mt.HasClient = s, true
	}
	if needsClient[mt.Kind] && !mt.HasClient {
		return nil, fmt.Errorf("%s needs client_id", mt.Kind)
	}
	// Only an assertion grant has an audience and a subject to name;
	// elsewhere they would be ignored, so they are refused.
	_, hasAud := m["audience"]
	_, hasSub := m["subject"]
	if (hasAud || hasSub) && mt.Kind != "oauth_jwt_bearer" {
		return nil, errors.New("audience and subject are for oauth_jwt_bearer")
	}
	if hasAud {
		a, _ := asStr(m["audience"])
		if !audienceOK(a) {
			return nil, errors.New("audience is an https issuer identifier, with no query or fragment")
		}
		mt.Audience = a
	}
	if hasSub {
		s, ok := asStr(m["subject"])
		if !ok || len(s) < 1 || len(s) > 256 || !printable(s) {
			return nil, errors.New("subject is 1 to 256 printable ASCII characters")
		}
		mt.Subject = s
	}
	if b, has := m["body"]; has {
		s, ok := asStr(b)
		if !ok || len([]rune(s)) < 1 || len([]rune(s)) > 4096 {
			return nil, errors.New("body is 1 to 4096 characters")
		}
		mt.Body, mt.HasBody = s, true
	}
	if mt.Kind == "github_app" && mt.HasBody {
		var j any
		if json.Unmarshal([]byte(mt.Body), &j) != nil {
			return nil, errors.New("a github_app body is a JSON object")
		}
		if _, ok := j.(map[string]any); !ok {
			return nil, errors.New("a github_app body is a JSON object")
		}
	}
	if mt.Kind == "cloudflare_child" {
		var j any
		json.Unmarshal([]byte(mt.Body), &j)
		if l, ok := j.([]any); !ok || len(l) == 0 {
			return nil, errors.New("a cloudflare_child body is a non-empty JSON array of policies")
		}
	}
	return mt, nil
}

// mintKeyPolicy checks what a mint needs of the value: an RSA key of 2048
// bits or more in PEM for the JWT kinds, and no control character where the
// value goes in a header.
func mintKeyPolicy(mt *MintSite, value string) (*rsa.PrivateKey, error) {
	switch mt.Kind {
	case "cloudflare_child":
		for i := 0; i < len(value); i++ {
			if value[i] < 0x20 || value[i] == 0x7f {
				return nil, errors.New("a cloudflare_child value goes in a header and holds a control character")
			}
		}
	case "oauth_jwt_bearer", "github_app":
		b, _ := pem.Decode([]byte(value))
		if b == nil {
			return nil, fmt.Errorf("%s needs an RSA private key in PEM", mt.Kind)
		}
		var k any
		var err error
		switch b.Type {
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
		default:
			err = errors.New("not a private key")
		}
		if err != nil {
			return nil, fmt.Errorf("%s needs an RSA private key in PEM", mt.Kind)
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok || rk.N.BitLen() < 2048 {
			return nil, fmt.Errorf("%s needs an RSA key of 2048 bits or more", mt.Kind)
		}
		return rk, nil
	}
	return nil, nil
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// tokenURL takes an https URL only as the WHATWG URL parser writes it: a
// lowercase host with no userinfo and no default or zero-led port, a path
// with no dot segment and nothing the parser would escape, and no fragment.
// It is stricter than the parser on hosts: ASCII names only, or a dotted
// quad.
// audienceOK says whether an assertion's audience is the server's issuer
// identifier as the server writes it (RFC 8414: https, no query, no
// fragment; compared as a plain string, so it is sent exactly as given),
// often with no path at all.
func audienceOK(a string) bool {
	if strings.ContainsAny(a, "?#") {
		return false
	}
	if strings.HasPrefix(a, "https://") && !strings.Contains(a[len("https://"):], "/") {
		a += "/"
	}
	_, _, ok := tokenURL(a)
	return ok
}

func tokenURL(u string) (host, target string, ok bool) {
	if len(u) > 2048 || !printable(u) || !strings.HasPrefix(u, "https://") {
		return "", "", false
	}
	rest := u[len("https://"):]
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return "", "", false
	}
	host, target = rest[:i], rest[i:]
	if !validOrigin("https://"+host) || strings.Contains(host, ":0") || !hostShapeOK(host) {
		return "", "", false
	}
	if strings.IndexByte(target, '#') >= 0 {
		return "", "", false
	}
	path, query, hasQ := strings.Cut(target, "?")
	if strings.ContainsAny(path, "\"<>\\`{}") || hasQ && strings.ContainsAny(query, "\"'<>") {
		return "", "", false
	}
	for _, seg := range strings.Split(path, "/") {
		switch strings.ToLower(seg) {
		case ".", "..", "%2e", ".%2e", "%2e.", "%2e%2e":
			return "", "", false
		}
	}
	return host, target, true
}

// hostShapeOK refuses a host the URL parser would read as an IPv4 address
// unless it is written as a canonical dotted quad, and a punycode label (the
// parser checks those, this does not).
func hostShapeOK(hp string) bool {
	h, _, _ := strings.Cut(hp, ":")
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if strings.HasPrefix(l, "xn--") {
			return false
		}
	}
	last := labels[len(labels)-1]
	numeric := last != "" && strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x")
	if !numeric {
		return true
	}
	if len(labels) != 4 {
		return false
	}
	for _, l := range labels {
		n, err := strconv.Atoi(l)
		if err != nil || n < 0 || n > 255 || strconv.Itoa(n) != l {
			return false
		}
	}
	return true
}

// minter is one key's minted token, and the mint under way when there is one:
// requests that come while it runs wait for it (single flight).
type minter struct {
	mu       sync.Mutex
	token    string
	until    float64 // seconds
	inflight *mintCall
}

type mintCall struct {
	done  chan struct{}
	token string
	err   error
}

// mintedToken gives key k's token for forward receipt of, minting one when
// none is good for another minute.
func (sp *SwapPoint) mintedToken(k *Key, of int64) (string, error) {
	mt := k.minter
	mt.mu.Lock()
	now := float64(sp.nowMs()) / 1000
	if mt.token != "" && mt.until-mintMargin > now {
		t := mt.token
		mt.mu.Unlock()
		return t, nil
	}
	if c := mt.inflight; c != nil {
		mt.mu.Unlock()
		<-c.done
		return c.token, c.err
	}
	c := &mintCall{done: make(chan struct{})}
	mt.inflight = c
	mt.mu.Unlock()

	tok, life, refresh, err := sp.mint(k, of, now)
	if err == nil {
		// Before the mint ends: the next one must send the rotated value.
		sp.retire(k, tok, refresh)
	}
	mt.mu.Lock()
	if err == nil {
		mt.token, mt.until = tok, now+life
	}
	mt.inflight = nil
	mt.mu.Unlock()
	c.token, c.err = tok, err
	close(c.done)
	return tok, err
}

// retire keeps a new token, and a refresh token the endpoint rotated in, for
// the scrub; the rotated one replaces the value. The last eight of each kind
// are kept.
func (sp *SwapPoint) retire(k *Key, tok string, refresh *string) {
	sp.scrubMu.Lock()
	defer sp.scrubMu.Unlock()
	k.retired = lastN(append(k.retired, secret(tok)), 8)
	if refresh != nil {
		k.retired = lastN(append(k.retired, k.value), 16)
		k.value = secret(*refresh)
	}
	sp.scrub.Store(newScrubber(sp.cfg.Keys))
}

func lastN(l []secret, n int) []secret {
	if len(l) > n {
		return append([]secret(nil), l[len(l)-n:]...)
	}
	return l
}

// mint asks the token endpoint for a token: the receipt first (section 9),
// since the long-lived value is about to leave, then one POST.
func (sp *SwapPoint) mint(k *Key, of int64, now float64) (string, float64, *string, error) {
	mt := k.Site.Mint
	hs, body, err := tokenRequest(k, now)
	if err != nil {
		return "", 0, nil, err
	}
	if err := sp.writeMintLine(of, k.Name, mt.Host); err != nil {
		return "", 0, nil, err
	}
	status, text, err := sp.tokenPost(mt, hs, body)
	if err != nil {
		return "", 0, nil, err
	}
	if status < 200 || status > 299 {
		return "", 0, nil, fmt.Errorf("the token endpoint answered %d", status)
	}
	tok, life, refresh, ok := tokenOf(mt, text, now)
	if !ok {
		return "", 0, nil, errors.New("the token endpoint gave no usable token")
	}
	return tok, life, refresh, nil
}

func rs256(claims []byte, key *rsa.PrivateKey) (string, error) {
	input := b64u([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + b64u(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + b64u(sig), nil
}

// formValue is encodeURIComponent with ! ' ( ) * escaped too.
func formValue(s string) string {
	out := make([]byte, 0, len(s))
	for _, c := range []byte(encodeURIComponent([]byte(s))) {
		if strings.IndexByte("!'()*", c) >= 0 {
			out = pctByte(out, c)
		} else {
			out = append(out, c)
		}
	}
	return string(out)
}

type formPairs []string

func (f formPairs) add(k, v string) formPairs { return append(f, k+"="+formValue(v)) }

var formType = Header{"Content-Type", "application/x-www-form-urlencoded"}

// tokenRequest is the token request for the key's kind.
func tokenRequest(k *Key, now float64) ([]Header, []byte, error) {
	mt := k.Site.Mint
	t := int64(math.Floor(now))
	switch mt.Kind {
	case "oauth_refresh":
		f := formPairs{}.add("grant_type", "refresh_token").add("refresh_token", string(k.value))
		if mt.HasClient {
			f = f.add("client_id", mt.ClientID)
		}
		return []Header{formType}, []byte(strings.Join(f, "&")), nil
	case "oauth_client_credentials":
		f := formPairs{}.add("grant_type", "client_credentials").add("client_id", mt.ClientID).add("client_secret", string(k.value))
		if mt.HasBody {
			f = f.add("scope", mt.Body)
		}
		return []Header{formType}, []byte(strings.Join(f, "&")), nil
	case "oauth_jwt_bearer":
		// RFC 7523: the client is the issuer and, unless the policy names
		// another, the subject; the audience is the token URL unless the
		// policy names the server's issuer identifier (which RFC 10070 and a
		// Workload Authorization Grant server want). Five minutes is enough
		// for one token request, and a fresh jti lets the server refuse a
		// replay of a captured assertion.
		sub, aud := mt.ClientID, mt.TokenURL
		if mt.Subject != "" {
			sub = mt.Subject
		}
		if mt.Audience != "" {
			aud = mt.Audience
		}
		jti := make([]byte, 16)
		if _, err := rand.Read(jti); err != nil {
			return nil, nil, err
		}
		c := newObj().str("iss", mt.ClientID).str("sub", sub).str("aud", aud)
		if mt.HasBody {
			c.str("scope", mt.Body)
		}
		a, err := rs256(c.num("iat", t).num("exp", t+300).str("jti", b64u(jti)).bytes(), k.rsaKey)
		if err != nil {
			return nil, nil, err
		}
		f := formPairs{}.add("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer").add("assertion", a)
		return []Header{formType}, []byte(strings.Join(f, "&")), nil
	case "github_app":
		// GitHub takes an app JWT of at most 10 minutes; iat a minute back
		// allows for clock drift.
		j, err := rs256(newObj().num("iat", t-60).num("exp", t+540).str("iss", mt.ClientID).bytes(), k.rsaKey)
		if err != nil {
			return nil, nil, err
		}
		hs := []Header{{"Authorization", "Bearer " + j}, {"Accept", "application/vnd.github+json"}}
		if mt.HasBody {
			hs = append(hs, Header{"Content-Type", "application/json"})
		}
		return hs, []byte(mt.Body), nil
	case "cloudflare_child":
		var pol bytes.Buffer
		if err := json.Compact(&pol, []byte(mt.Body)); err != nil {
			return nil, nil, err
		}
		b := newObj().str("name", "stand-in-"+strings.ToLower(k.Name)+"-"+strconv.FormatInt(t, 10)).raw("policies", pol.Bytes()).
			str("expires_on", time.Unix(t+3600, 0).UTC().Format("2006-01-02T15:04:05Z")).bytes()
		return []Header{{"Authorization", "Bearer " + string(k.value)}, {"Content-Type", "application/json"}}, b, nil
	}
	return nil, nil, errors.New("unknown mint kind")
}

// tokenOf reads the token from a token endpoint's answer: the token, its life
// in seconds, and a rotated refresh token when there is one.
func tokenOf(mt *MintSite, text []byte, now float64) (string, float64, *string, bool) {
	// Numbers stay exact: one too large for a float elsewhere in the answer
	// must not make it unreadable.
	// Valid UTF-8 only: decoders replace bad bytes in different ways, and a
	// refresh token read from them is sent back.
	if !utf8.Valid(text) {
		return "", 0, nil, false
	}
	j, err := parseAny(text)
	if err != nil {
		return "", 0, nil, false
	}
	o, _ := j.(map[string]any)
	var tok any
	life := 3600.0
	var refresh *string
	switch mt.Kind {
	case "github_app":
		tok = o["token"]
		if e, has := o["expires_at"]; has {
			// RFC 3339 and nothing else: time.Parse also reads a one-digit hour.
			s, ok := e.(string)
			at, err := time.Parse(time.RFC3339Nano, s)
			if !ok || err != nil || !rfc3339Re.MatchString(s) {
				return "", 0, nil, false
			}
			life = float64(at.UnixMilli())/1000 - now
		}
	case "cloudflare_child":
		if r, ok := o["result"].(map[string]any); ok {
			tok = r["value"]
		}
	default:
		tok = o["access_token"]
		if e, has := o["expires_in"]; has {
			n, ok := e.(json.Number)
			f, err := n.Float64()
			if !ok || err != nil || f != math.Trunc(f) || f < 1 {
				return "", 0, nil, false
			}
			life = f
		}
		if r, has := o["refresh_token"]; has && mt.Kind == "oauth_refresh" {
			s, ok := r.(string)
			if !ok || s == "" {
				return "", 0, nil, false
			}
			refresh = &s
		}
	}
	s, ok := tok.(string)
	if !ok || len(s) < 1 || len(s) > 4096 || !printable(s) {
		return "", 0, nil, false
	}
	return s, math.Min(life, mintMaxLife), refresh, true
}

var rfc3339Re = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$`)

// tokenPost sends the token request: a POST, never redirected, answered
// within 15 seconds and in at most 64 KiB.
func (sp *SwapPoint) tokenPost(mt *MintSite, hs []Header, body []byte) (int, []byte, error) {
	raw, before, err := sp.dialOrigin(mt.Host)
	if err != nil {
		return 0, nil, err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(mintTimeout))
	bw := bufio.NewWriter(raw)
	fmt.Fprintf(bw, "POST %s%s HTTP/1.1\r\nHost: %s\r\n", before, mt.Target, mt.Host)
	accept := false
	for _, h := range hs {
		accept = accept || strings.EqualFold(h.Name, "Accept")
	}
	if !accept {
		bw.WriteString("Accept: application/json\r\n")
	}
	for _, h := range hs {
		bw.WriteString(h.Name + ": " + h.Value + "\r\n")
	}
	bw.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
	bw.Write(body)
	if err := bw.Flush(); err != nil {
		return 0, nil, err
	}
	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: "POST"})
	for err == nil && resp.StatusCode >= 100 && resp.StatusCode < 200 {
		resp.Body.Close()
		resp, err = http.ReadResponse(br, &http.Request{Method: "POST"})
	}
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, mintMaxBody+1))
	if err != nil {
		return 0, nil, err
	}
	if len(b) > mintMaxBody {
		b = nil
	}
	return resp.StatusCode, b, nil
}

// writeMintLine writes the receipt line for a mint (section 9): the key, the
// token endpoint's host, and the forward it is for.
func (sp *SwapPoint) writeMintLine(of int64, name, host string) error {
	return sp.writeLine(func(o *jobj) { o.str("decision", "mint").num("of", of).str("name", name).str("host", host) })
}

// writeLine appends one receipt line: v, n and ts, what fill adds, and the
// link to the line before.
func (sp *SwapPoint) writeLine(fill func(o *jobj)) error {
	sp.rmu.Lock()
	defer sp.rmu.Unlock()
	o := newObj().str("v", "sti1").num("n", sp.rn).
		str("ts", time.UnixMilli(sp.nowMs()).UTC().Format("2006-01-02T15:04:05.000Z"))
	fill(o)
	line := o.str("prev", sp.rprev).bytes()
	if fi, err := os.Stat(sp.cfg.ReceiptsPath); err != nil || !os.SameFile(fi, sp.rfi) {
		return errors.New("the receipts file is gone or was replaced")
	}
	if _, err := sp.rf.Write(append(line, '\n')); err != nil {
		_ = sp.rf.Truncate(sp.rsize)
		return err
	}
	if sp.cfg.Relay || sp.cfg.SyncReceipts {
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
