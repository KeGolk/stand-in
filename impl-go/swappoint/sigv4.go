package swappoint

// SigV4 sites (section 5.2): the agent signs with its handle as the
// access key id and any secret; the swap point checks the shape and signs the
// request again with the key's real access key id and value.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

type SigV4Site struct {
	AccessKeyID string
	Region      string
	Service     string
}

var (
	accessKeyRe = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	awsNameRe   = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	agentAuthRe = regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=([^/\s,]+)/(\d{8})/([a-z0-9-]+)/([a-z0-9-]+)/aws4_request, ?SignedHeaders=[a-z0-9;-]+, ?Signature=[0-9a-f]{64}$`)
)

func unreserved(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

// uriEncode keeps the RFC 3986 unreserved characters (and '/' unless slash)
// and writes every other byte as %XX in upper case.
func uriEncode(s string, slash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if unreserved(c) || (!slash && c == '/') {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// queryAuth: SigV4 query signing parameters, lowercased. A request with any of
// them is refused: one way of signing per request, and a query signature could
// be echoed back by the upstream.
var queryAuth = map[string]bool{"x-amz-algorithm": true, "x-amz-credential": true, "x-amz-date": true, "x-amz-expires": true,
	"x-amz-signedheaders": true, "x-amz-signature": true, "x-amz-security-token": true}

// s3Family are the services that sign the path as it is and always send the
// payload hash (botocore's endpoint rules say disableDoubleEncoding for exactly
// these); every other service encodes the path once more.
var s3Family = map[string]bool{"s3": true, "s3-outposts": true, "s3-object-lambda": true, "s3express": true}

// sigv4Writes are the headers the swap point writes itself at a SigV4 site; the
// agent's own do not go on.
var sigv4Writes = map[string]bool{"authorization": true, "x-amz-date": true, "x-amz-content-sha256": true, "x-amz-security-token": true}

func canonicalPiece(s string) bool {
	d, err := url.PathUnescape(s)
	if err != nil || !utf8.ValidString(d) {
		return false
	}
	return uriEncode(d, true) == s
}

// canonicalTarget: is every path segment and query name and value encoded the
// way AWS canonicalises it?
func canonicalTarget(target string) bool {
	path, query, hasQ := strings.Cut(target, "?")
	for _, s := range strings.Split(path, "/") {
		if !canonicalPiece(s) {
			return false
		}
	}
	if !hasQ {
		return true
	}
	if query == "" {
		return false
	}
	for _, p := range strings.Split(query, "&") {
		k, v, _ := strings.Cut(p, "=")
		if k == "" || !canonicalPiece(k) || !canonicalPiece(v) {
			return false
		}
	}
	return true
}

func trimAll(v string) string { return strings.Join(strings.Fields(v), " ") }

func hmacSHA(k []byte, s string) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte(s))
	return m.Sum(nil)
}

func hexSHA(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func amzDate(ms int64) string { return time.UnixMilli(ms).UTC().Format("20060102T150405Z") }

// signV4 returns the Authorization value. sign names the headers to sign
// (lowercase); host is always signed.
func signV4(method, host, target string, headers []Header, body []byte, s *SigV4Site, secret, date string, sign map[string]bool) string {
	path, query, _ := strings.Cut(target, "?")
	uri := path
	if !s3Family[s.Service] {
		uri = uriEncode(path, false)
	}
	var q []string
	if query != "" {
		type kv struct{ k, v string }
		var ps []kv
		for _, p := range strings.Split(query, "&") {
			k, v, _ := strings.Cut(p, "=")
			ps = append(ps, kv{k, v})
		}
		sort.SliceStable(ps, func(i, j int) bool {
			if ps[i].k != ps[j].k {
				return ps[i].k < ps[j].k
			}
			return ps[i].v < ps[j].v
		})
		for _, p := range ps {
			q = append(q, p.k+"="+p.v)
		}
	}
	all := map[string][]string{"host": {host}}
	for _, h := range headers {
		l := strings.ToLower(h.Name)
		if l != "host" && sign[l] {
			all[l] = append(all[l], trimAll(h.Value))
		}
	}
	names := make([]string, 0, len(all))
	for n := range all {
		names = append(names, n)
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, n := range names {
		ch.WriteString(n + ":" + strings.Join(all[n], ",") + "\n")
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{method, uri, strings.Join(q, "&"), ch.String(), signed, hexSHA(body)}, "\n")
	day := date[:8]
	scope := day + "/" + s.Region + "/" + s.Service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + hexSHA([]byte(canonical))
	k := hmacSHA(hmacSHA(hmacSHA(hmacSHA([]byte("AWS4"+secret), day), s.Region), s.Service), "aws4_request")
	return "AWS4-HMAC-SHA256 Credential=" + s.AccessKeyID + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + hex.EncodeToString(hmacSHA(k, toSign))
}

// sigV4Headers is what goes upstream for a SigV4 key: the agent's headers
// without its date, payload hash, token and Authorization; the payload hash
// header for the S3 family (or when the agent sent one); a fresh date; the signature.
func sigV4Headers(in []Header, d *dec, host string) []Header {
	k := d.key
	var out []Header
	had := false
	for _, h := range in {
		ln := strings.ToLower(h.Name)
		had = had || ln == "x-amz-content-sha256"
		if !sigv4Writes[ln] {
			out = append(out, h)
		}
	}
	if s3Family[k.Site.SigV4.Service] || had {
		out = append(out, Header{"X-Amz-Content-SHA256", hexSHA(d.req.Body)})
	}
	date := amzDate(d.atMs)
	out = append(out, Header{"X-Amz-Date", date})
	sign := map[string]bool{}
	for _, h := range out {
		l := strings.ToLower(h.Name)
		if strings.HasPrefix(l, "x-amz-") || l == "content-type" || l == "content-md5" {
			sign[l] = true
		}
	}
	return append(out, Header{"Authorization", signV4(d.req.Method, host, d.rest, out, d.req.Body, k.Site.SigV4, string(k.value), date, sign)})
}
