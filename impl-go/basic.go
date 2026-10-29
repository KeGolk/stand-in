package main

// Basic sites (section 5.2): git's HTTP login. The agent sends Basic with its
// handle as the password; the swap point sends the value instead. A handle
// in any Basic header is found as what the base64 decodes to (7.4 step 3),
// and a Basic site reads one gzip coding as it decompresses (step 7).

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"io"
	"regexp"
	"strings"
)

type BasicSite struct{ Username string }

var (
	basicUserRe  = regexp.MustCompile(`^[\x20-\x39\x3b-\x7e]{1,256}$`)
	basicTokenRe = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

func basicOf(user, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+secret))
}

// basicCredential is what a header value of Basic and standard base64 decodes
// to, byte for byte, or "" when it is not one. Only base64 that encodes back
// the same, so every implementation reads one string.
func basicCredential(v string) string {
	v = strings.Trim(v, " \t")
	i := strings.IndexAny(v, " \t")
	if i < 0 || asciiLower(v[:i]) != "basic" {
		return ""
	}
	tok := strings.TrimLeft(v[i:], " \t")
	if len(tok)%4 != 0 || !basicTokenRe.MatchString(tok) {
		return ""
	}
	b, err := base64.StdEncoding.DecodeString(tok)
	if err != nil || base64.StdEncoding.EncodeToString(b) != tok {
		return ""
	}
	return string(b)
}

// gunzipped is a body sent with Content-Encoding gzip, the only coding, as it
// decompresses; else nil. Only one member with no optional header field (as
// git writes it), its CRC and size right, nothing after it, and at most max
// bytes: what follows a member some upstreams read and others drop.
func gunzipped(req *Request, max int64) []byte {
	n := 0
	ok := false
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "Content-Encoding") {
			n++
			ok = strings.ToLower(strings.TrimSpace(h.Value)) == "gzip"
		}
	}
	b := req.Body
	if n != 1 || !ok || len(b) < 18 || b[0] != 0x1f || b[1] != 0x8b || b[2] != 8 || b[3] != 0 {
		return nil
	}
	// A bytes.Reader is an io.ByteReader, so flate reads no further than the
	// deflate stream and what is left is the trailer.
	r := bytes.NewReader(b[10:])
	out, err := io.ReadAll(io.LimitReader(flate.NewReader(r), max+1))
	if err != nil || int64(len(out)) > max || r.Len() != 8 {
		return nil
	}
	t := b[len(b)-8:]
	if binary.LittleEndian.Uint32(t) != crc32.ChecksumIEEE(out) || binary.LittleEndian.Uint32(t[4:]) != uint32(len(out)) {
		return nil
	}
	return out
}
