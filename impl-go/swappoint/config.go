package swappoint

import (
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // tz names resolve the same on every machine
)

// Detail is a secret_use authorization detail, or the policy part of a key.
type Detail struct {
	Identifier string
	Locations  []string
	Actions    []string // empty: any
	Paths      []string // empty: any
	DenyPaths  []string // never these, whatever Paths allows
	PerMinute  int64    // -1: not set
	Quota      int64    // -1: not set
	Hours      string   // "": not set
	hs, he     int
	Tz         string         // "": the swap point's local time
	loc        *time.Location // Tz loaded
	Approval   int            // 0 none, 1 writes, 2 each
}

// receiptsHead is the line count and the link over the last line.
type receiptsHead struct {
	count int64
	last  string
}

var approvalNames = []string{"none", "writes", "each"}

const defaultMaxBody = 16 << 20

type Site struct {
	Query    string // set for a query site
	Header   string // set for a header site
	Template string
	Prefix   string
	SigV4    *SigV4Site // set for a SigV4 site
	Basic    *BasicSite // set for a Basic site
	Mint     *MintSite  // set for a minted site: a header site whose secret is a token minted with the value
}

func (s Site) isQuery() bool { return s.Query != "" }

func (s Site) json() []byte {
	if s.Basic != nil {
		return newObj().raw("basic", newObj().str("username", s.Basic.Username).bytes()).bytes()
	}
	if s.SigV4 != nil {
		return newObj().raw("sigv4", newObj().str("region", s.SigV4.Region).str("service", s.SigV4.Service).bytes()).bytes()
	}
	if s.isQuery() {
		return newObj().str("query", s.Query).str("prefix", s.Prefix).bytes()
	}
	o := newObj().str("header", s.Header).str("template", s.Template).str("prefix", s.Prefix)
	if s.Mint != nil {
		// The manifest shows only a mint's kind (section 5.2).
		o.raw("mint", newObj().str("kind", s.Mint.Kind).bytes())
	}
	return o.bytes()
}

type Key struct {
	Name    string
	value   secret
	Site    Site
	Exp     int64
	HasExp  bool
	Note    string
	HasNote bool
	Policy  *Detail
	Fields  []string // withhold_fields: JSON fields whose string values its responses never show
	// body_handles "pass" (section 7.4): a request with this key's handle may
	// carry handles in its body, which go out as they are.
	PassBody bool
	// always_ask (section 8.2): no pass answer approves this key.
	AlwaysAsk bool

	// A minted site's state: the RSA key a JWT kind signs with, the cached
	// token, and the minted tokens and rotated-out values still scrubbed, each
	// kind in its own list: in one, a run of rotations pushed out tokens that
	// still work.
	rsaKey          *rsa.PrivateKey
	minter          *minter
	minted, retired []secret
}

type Config struct {
	Audience     string
	PublicURL    string
	publicPath   string   // the path of PublicURL, often empty
	LocalNames   []string // other names a local swap point is reached by (section 7.1)
	Relay        bool
	Upstream     string // host:port of the harness upstream; empty: real egress (section 7.7)
	CustodianID  string
	Custodian    *pubKey
	ApproverURL  string
	DeviceKeys   []*pubKey
	ReceiptsPath string
	ReceiptKey   []byte
	ReceiptsHead *receiptsHead // what the custodian kept of the log; checked at start
	HandleTTL    int64
	MaxBody      int64
	Keys         []*Key
	TestControl  bool
	SyncReceipts bool // every receipt on disk before the request leaves, as on a relay (section 9)
	mcpHarness   bool // the MCP suite's config: standin_harness and no test_control member
}

var (
	nameRe      = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	fieldNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	prefixRe    = regexp.MustCompile(`^(?:[A-Za-z0-9-]{0,15}[_-])?$`)
	methodRe    = regexp.MustCompile(`^[A-Z]+$`)
	queryRe     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	hoursRe     = regexp.MustCompile(`^([0-9]{2})-([0-9]{2})$`)
	zoneRe      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)*$`)
)

// validOrigin checks an https origin: lowercase host, no path, no default port.
func validOrigin(o string) bool {
	if !strings.HasPrefix(o, "https://") {
		return false
	}
	hp := o[len("https://"):]
	h, ok := normHost(hp)
	if !ok || h != hp {
		return false
	}
	if i := strings.IndexByte(hp, ':'); i >= 0 && hp[i+1:] == "443" {
		return false
	}
	return true
}

// normHost applies the section 7.4 step 1 host rule. It returns the
// normalised host (with port when one was given).
func normHost(raw string) (string, bool) {
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x21 || raw[i] > 0x7e {
			return "", false
		}
	}
	h := strings.ToLower(raw)
	port := ""
	if i := strings.IndexByte(h, ':'); i >= 0 {
		port = h[i+1:]
		h = h[:i]
		if port == "" || len(port) > 5 || port[0] == '0' {
			return "", false
		}
		for j := 0; j < len(port); j++ {
			if port[j] < '0' || port[j] > '9' {
				return "", false
			}
		}
		pn, _ := strconv.Atoi(port)
		if pn > 65535 {
			return "", false
		}
	}
	h = strings.TrimRight(h, ".")
	if h == "" || h[0] == '.' {
		return "", false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' {
			return "", false
		}
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" {
			return "", false
		}
	}
	if port != "" {
		return h + ":" + port, true
	}
	return h, true
}

func parseHours(s string) (int, int, bool) {
	m := hoursRe.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	if a > 24 || b > 24 || a == b {
		return 0, 0, false
	}
	return a, b, true
}

// parseDetail reads a secret_use detail (grant) or a key policy (isKey).
// Unknown members are refused.
func parseDetail(m map[string]any, isKey bool) (*Detail, error) {
	d := &Detail{PerMinute: -1, Quota: -1}
	for k, v := range m {
		switch k {
		case "type":
			if isKey {
				return nil, fmt.Errorf("unknown member %q", k)
			}
			if s, _ := asStr(v); s != "secret_use" {
				return nil, errors.New("type is not secret_use")
			}
		case "identifier":
			if isKey {
				return nil, fmt.Errorf("unknown member %q", k)
			}
			s, ok := asStr(v)
			if !ok || s == "" {
				return nil, errors.New("identifier")
			}
			d.Identifier = s
		case "name", "value", "site", "exp", "note", "withhold_fields", "body_handles", "always_ask":
			if !isKey {
				return nil, fmt.Errorf("unknown member %q", k)
			}
		case "locations":
			l, ok := asStrList(v)
			if !ok || len(l) == 0 {
				return nil, errors.New("locations")
			}
			for _, o := range l {
				if !validOrigin(o) {
					return nil, errors.New("a location is not an https origin")
				}
			}
			d.Locations = l
		case "actions":
			l, ok := asStrList(v)
			if !ok {
				return nil, errors.New("actions")
			}
			for _, a := range l {
				if !methodRe.MatchString(a) {
					return nil, errors.New("an action is not an uppercase method")
				}
			}
			d.Actions = l
		case "paths":
			l, ok := asStrList(v)
			if !ok {
				return nil, errors.New("paths")
			}
			for _, p := range l {
				if !strings.HasPrefix(p, "/") {
					return nil, errors.New("a path does not start with /")
				}
				for i := 0; i < len(p); i++ {
					if p[i] < 0x21 || p[i] > 0x7e {
						return nil, errors.New("a path is not printable ASCII")
					}
				}
			}
			d.Paths = l
		case "deny_paths":
			l, ok := asStrList(v)
			if !ok || len(l) > 64 {
				return nil, errors.New("deny_paths is a list of up to 64 paths")
			}
			for _, p := range l {
				if !denyPattern(p) {
					return nil, errors.New("a deny path is not a plain path with * only as a whole segment")
				}
			}
			d.DenyPaths = l
		case "limits":
			lm, ok := v.(map[string]any)
			if !ok {
				return nil, errors.New("limits")
			}
			for lk, lv := range lm {
				switch lk {
				case "per_minute":
					n, ok := asInt(lv)
					if !ok || n < 1 {
						return nil, errors.New("limits.per_minute")
					}
					d.PerMinute = n
				case "quota":
					n, ok := asInt(lv)
					if !ok || n < 1 {
						return nil, errors.New("limits.quota")
					}
					d.Quota = n
				case "hours":
					s, ok := asStr(lv)
					if !ok {
						return nil, errors.New("limits.hours")
					}
					a, b, ok := parseHours(s)
					if !ok {
						return nil, errors.New("limits.hours")
					}
					d.Hours, d.hs, d.he = s, a, b
				case "tz":
					s, ok := asStr(lv)
					if !ok || !zoneRe.MatchString(s) || s == "Local" {
						return nil, errors.New("limits.tz")
					}
					loc, err := time.LoadLocation(s)
					if err != nil {
						return nil, errors.New("limits.tz")
					}
					d.Tz, d.loc = s, loc
				default:
					return nil, fmt.Errorf("unknown limit %q", lk)
				}
			}
		case "approval":
			s, _ := asStr(v)
			found := false
			for i, n := range approvalNames {
				if s == n {
					d.Approval = i
					found = true
				}
			}
			if !found {
				return nil, errors.New("approval")
			}
		default:
			return nil, fmt.Errorf("unknown member %q", k)
		}
	}
	if d.Tz != "" && d.Hours == "" {
		return nil, errors.New("limits.tz needs limits.hours")
	}
	if !isKey {
		if _, ok := m["type"]; !ok {
			return nil, errors.New("type missing")
		}
		if d.Identifier == "" {
			return nil, errors.New("identifier missing")
		}
	}
	if len(d.Locations) == 0 {
		return nil, errors.New("locations missing")
	}
	return d, nil
}

func (d *Detail) limitsJSON() []byte {
	o := newObj()
	if d.PerMinute >= 0 {
		o.num("per_minute", d.PerMinute)
	}
	if d.Quota >= 0 {
		o.num("quota", d.Quota)
	}
	if d.Hours != "" {
		o.str("hours", d.Hours)
	}
	if d.Tz != "" {
		o.str("tz", d.Tz)
	}
	return o.bytes()
}

// parseSite reads the site of the key called name.
func parseSite(v any, name string) (Site, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return Site{}, errors.New("site is not an object")
	}
	var s Site
	mv, hasMint := m["mint"]
	if v4, ok := m["sigv4"]; ok {
		o, ok := v4.(map[string]any)
		if !ok || len(m) != 1 || len(o) != 3 {
			return Site{}, errors.New("a sigv4 site is the whole site: access_key_id, region and service")
		}
		a, ok1 := asStr(o["access_key_id"])
		r, ok2 := asStr(o["region"])
		sv, ok3 := asStr(o["service"])
		if !ok1 || !ok2 || !ok3 || !accessKeyRe.MatchString(a) || !awsNameRe.MatchString(r) || !awsNameRe.MatchString(sv) {
			return Site{}, errors.New("site.sigv4")
		}
		return Site{SigV4: &SigV4Site{AccessKeyID: a, Region: r, Service: sv}}, nil
	}
	if b, ok := m["basic"]; ok {
		o, ok := b.(map[string]any)
		if !ok || len(m) != 1 || len(o) != 1 {
			return Site{}, errors.New("a basic site is the whole site: username")
		}
		u, ok := asStr(o["username"])
		if !ok || !basicUserRe.MatchString(u) {
			return Site{}, errors.New("site.basic.username")
		}
		return Site{Basic: &BasicSite{Username: u}}, nil
	}
	_, isQ := m["query"]
	_, isH := m["header"]
	if !isQ {
		s.Header = "Authorization"
	}
	if hasMint {
		if isQ {
			return Site{}, errors.New("a query site has no mint")
		}
		mt, err := parseMint(mv)
		if err != nil {
			return Site{}, err
		}
		s.Mint = mt
	}
	if isQ && isH {
		return Site{}, errors.New("site names both header and query")
	}
	for k, x := range m {
		if k == "mint" {
			continue
		}
		str, ok := asStr(x)
		if !ok {
			return Site{}, fmt.Errorf("site.%s", k)
		}
		switch k {
		case "query":
			if !queryRe.MatchString(str) {
				return Site{}, errors.New("site.query")
			}
			s.Query = str
		case "header":
			if !isToken(str) || strings.HasPrefix(strings.ToLower(str), "sti-") {
				return Site{}, errors.New("site.header")
			}
			s.Header = str
		case "template":
			if isQ {
				return Site{}, errors.New("a query site has no template")
			}
			s.Template = str
		case "prefix":
			if !prefixRe.MatchString(str) {
				return Site{}, errors.New("site.prefix")
			}
			s.Prefix = str
		default:
			return Site{}, fmt.Errorf("unknown site member %q", k)
		}
	}
	if !isQ {
		if _, has := m["template"]; !has {
			s.Template = "Bearer {secret}" // each member defaults on its own (section 5.2)
		}
		if strings.Count(s.Template, "{secret}") != 1 {
			return Site{}, errors.New("site.template must hold {secret} once")
		}
		for i := 0; i < len(s.Template); i++ {
			if s.Template[i] < 0x20 || s.Template[i] == 0x7f {
				return Site{}, errors.New("site.template")
			}
		}
	}
	// The search (section 7.4 step 3) must find the handle where this site puts
	// it. One it does not find would go out as it is, on a request no rule of the
	// key has looked at.
	h := mintHandle(name)
	filled := "/?" + s.Query + "=" + s.Prefix + h
	if !isQ {
		filled = strings.Replace(s.Template, "{secret}", s.Prefix+h, 1)
	}
	if fs := findHandles(filled); len(fs) != 1 || filled[fs[0].start:fs[0].end] != h {
		return Site{}, errors.New("a handle in this site would not be found: no letter or digit may stand next to {secret}")
	}
	return s, nil
}

func loadConfig(path string) (*Config, error) {
	if path == "" {
		return nil, errors.New("--config FILE is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("cannot read the config file")
	}
	m, err := strictObj(raw)
	if err != nil {
		return nil, errors.New("the config is not a JSON object, each member once")
	}
	return configFrom(m)
}

// configFrom builds a Config from a parsed harness config or, through
// ParsePolicy, a product's policy with its values put in.
func configFrom(m map[string]any) (*Config, error) {
	c := &Config{}
	c.Audience, _ = asStr(m["audience"])
	c.Audience = strings.TrimRight(c.Audience, "/")
	if c.Audience == "" {
		return nil, errors.New("audience")
	}
	c.PublicURL, _ = asStr(m["public_url"])
	c.PublicURL = strings.TrimRight(c.PublicURL, "/")
	if c.PublicURL == "" {
		c.PublicURL = c.Audience
	}
	if _, after, ok := strings.Cut(c.PublicURL, "://"); ok {
		if i := strings.IndexByte(after, '/'); i >= 0 {
			c.publicPath = after[i:]
		}
	}
	c.Relay, _ = m["relay"].(bool)
	if v, has := m["local_names"]; has {
		names, ok := v.([]any)
		if !ok || c.Relay || len(names) > 16 {
			return nil, errors.New("local_names is a list of up to 16 names, for a local swap point")
		}
		for _, x := range names {
			n, _ := asStr(x)
			if !validOrigin("https://" + n) {
				return nil, errors.New("local_names holds host names in lower case, each with a port when it is not this swap point's")
			}
			c.LocalNames = append(c.LocalNames, n)
		}
	}
	c.TestControl, _ = m["test_control"].(bool)
	_, hasTC := m["test_control"]
	c.mcpHarness = m["standin_harness"] != nil && !hasTC
	// No upstream: the swap point reaches the real hosts (section 7.7).
	if uv, has := m["upstream"]; has {
		up, _ := asStr(uv)
		if !strings.HasPrefix(up, "http://") || len(up) == len("http://") {
			return nil, errors.New("upstream must be http://host:port")
		}
		c.Upstream = strings.TrimRight(strings.TrimPrefix(up, "http://"), "/")
	}
	if cu, ok := m["custodian"].(map[string]any); ok {
		c.CustodianID, _ = asStr(cu["id"])
		k, err := parseJWK(cu["jwk"])
		if err != nil {
			return nil, errors.New("custodian.jwk: " + err.Error())
		}
		c.Custodian = k
	}
	if ap, ok := m["approver"].(map[string]any); ok {
		c.ApproverURL, _ = asStr(ap["url"])
		if dk, ok := ap["device_keys"].([]any); ok {
			for _, x := range dk {
				jv := x
				if mm, ok := x.(map[string]any); ok {
					if j, has := mm["jwk"]; has {
						jv = j
					}
				}
				k, err := parseJWK(jv)
				if err != nil {
					return nil, errors.New("approver.device_keys: " + err.Error())
				}
				c.DeviceKeys = append(c.DeviceKeys, k)
			}
		}
	}
	if err := parseReceipts(m, c); err != nil {
		return nil, err
	}
	if t, has := m["handle_ttl"]; has {
		n, ok := asInt(t)
		if !ok || n < 0 {
			return nil, errors.New("handle_ttl")
		}
		c.HandleTTL = n
	}
	c.MaxBody = defaultMaxBody
	if t, has := m["max_body"]; has {
		n, ok := asInt(t)
		if !ok || n < 1<<20 || n > 64<<20 {
			return nil, errors.New("max_body must be 1048576 to 67108864 bytes")
		}
		c.MaxBody = n
	}
	kl, ok := m["keys"].([]any)
	if !ok {
		return nil, errors.New("keys")
	}
	seen := map[string]bool{}
	for i, x := range kl {
		km, ok := x.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("keys[%d] is not an object", i)
		}
		k, err := parseKey(km)
		if err != nil {
			return nil, fmt.Errorf("keys[%d]: %s", i, err.Error())
		}
		if seen[k.Name] {
			return nil, fmt.Errorf("keys[%d]: duplicate name", i)
		}
		seen[k.Name] = true
		c.Keys = append(c.Keys, k)
	}
	return c, nil
}

// parseReceipts reads the receipts member: the log's path, its HMAC key and,
// when the custodian kept one, its head.
func parseReceipts(m map[string]any, c *Config) error {
	rc, ok := m["receipts"].(map[string]any)
	if !ok {
		return errors.New("receipts")
	}
	c.ReceiptsPath, _ = asStr(rc["path"])
	kh, _ := asStr(rc["key_hex"])
	var err error
	c.ReceiptKey, err = hex.DecodeString(kh)
	if err != nil || len(c.ReceiptKey) < 32 || c.ReceiptsPath == "" {
		return errors.New("receipts.path or receipts.key_hex (at least 32 bytes)")
	}
	if v := rc["head"]; v != nil {
		h, _ := v.(map[string]any)
		n, ok1 := asInt(h["count"])
		last, ok2 := asStr(h["last"])
		if !ok1 || !ok2 || n < 0 {
			return errors.New("receipts.head is {count, last}")
		}
		c.ReceiptsHead = &receiptsHead{n, last}
	}
	return nil
}

func parseKey(m map[string]any) (*Key, error) {
	k := &Key{}
	name, _ := asStr(m["name"])
	if !nameRe.MatchString(name) {
		return nil, errors.New("name")
	}
	k.Name = name
	val, ok := asStr(m["value"])
	if !ok || len([]rune(val)) < 8 {
		return nil, errors.New("value missing or shorter than 8 characters")
	}
	k.value = secret(val)
	sv, given := m["site"]
	if !given {
		sv = map[string]any{} // each member defaults on its own (section 5.2)
	}
	site, err := parseSite(sv, name)
	if err != nil {
		return nil, err
	}
	k.Site = site
	if site.Mint != nil {
		if k.rsaKey, err = mintKeyPolicy(site.Mint, val); err != nil {
			return nil, err
		}
		k.minter = &minter{}
	}
	if e, has := m["exp"]; has {
		n, ok := asInt(e)
		if !ok {
			return nil, errors.New("exp")
		}
		k.Exp, k.HasExp = n, true
	}
	if n, has := m["note"]; has {
		s, ok := asStr(n)
		if !ok {
			return nil, errors.New("note")
		}
		k.Note, k.HasNote = s, true
	}
	if b, has := m["body_handles"]; has {
		s, ok := asStr(b)
		if !ok || (s != "refuse" && s != "pass") {
			return nil, errors.New(`body_handles is "refuse" or "pass"`)
		}
		k.PassBody = s == "pass"
	}
	if a, has := m["always_ask"]; has {
		b, ok := a.(bool)
		if !ok {
			return nil, errors.New("always_ask is true or false")
		}
		k.AlwaysAsk = b
	}
	if f, has := m["withhold_fields"]; has {
		l, ok := asStrList(f)
		if !ok || len(l) < 1 || len(l) > 64 {
			return nil, errors.New("withhold_fields is 1 to 64 field names")
		}
		for _, n := range l {
			if !fieldNameRe.MatchString(n) {
				return nil, errors.New("a withheld field name is 1 to 64 of A-Z a-z 0-9 _ -")
			}
		}
		k.Fields = l
	}
	d, err := parseDetail(m, true)
	if err != nil {
		return nil, err
	}
	// With no card to show (approval none) "always ask" would promise what it
	// cannot keep (section 8.2).
	if k.AlwaysAsk && d.Approval == 0 {
		return nil, errors.New("always_ask needs approval writes or each")
	}
	d.Identifier = name
	k.Policy = d
	return k, nil
}
