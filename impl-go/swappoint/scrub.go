package swappoint

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type form struct {
	b   []byte
	rep []byte
}

// found says what a scrub met: a form of a value, a credential shape, or text
// it had to withhold (section 9's notice line).
type found struct{ value, credential, withheld bool }

// Credentials an upstream hands out (section 7.5): a key that can make keys
// must not become a key the agent holds. Each shape is a prefix the issuer
// chose so scanners find it, then a run of one character set; the run is
// taken greedily, between min and max characters. max is noMax where the issuer
// fixes no length: GitHub's app tokens hold a JWT and grow with its claims, and
// a bound put there for the stream's sake let the rest out after the mark.
type shape struct {
	prefixes []string
	set      func(byte) bool
	min, max int
}

const noMax = math.MaxInt

func alnum(c byte) bool       { return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }
func alnumU(c byte) bool      { return alnum(c) || c == '_' }
func alnumUD(c byte) bool     { return alnum(c) || c == '_' || c == '-' }
func alnumD(c byte) bool      { return alnum(c) || c == '-' }
func lowerHexDig(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }
func hexDig(c byte) bool      { return lowerHexDig(c) || c >= 'A' && c <= 'F' }
func lowerHexD(c byte) bool   { return lowerHexDig(c) || c == '-' }
func alnumUDDot(c byte) bool  { return alnumUD(c) || c == '.' }
func alnumUDEq(c byte) bool   { return alnumUD(c) || c == '=' }
func sentrySet(c byte) bool   { return alnumUD(c) || c == '+' || c == '/' || c == '=' }

var shapes = []shape{
	{[]string{"ghs_", "ghu_"}, alnumUDDot, 36, noMax},
	{[]string{"ghp_", "gho_", "ghr_"}, alnum, 36, noMax},
	{[]string{"github_pat_"}, alnumU, 22, noMax},
	{[]string{"glpat-", "glptt-", "gldt-", "glrt-", "glrtr-", "glsoat-", "glcbt-", "glimt-", "glagent-", "gloas-", "glft-", "gljsrt-", "glwt-", "glffct-", "glhcat-"}, alnumUDDot, 20, noMax},
	{[]string{"xoxa-", "xoxb-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-"}, alnumD, 10, noMax},
	{[]string{"sk-proj-", "sk-svcacct-", "sk-admin-", "sk-ant-", "sk-None-"}, alnumUD, 20, noMax},
	{[]string{"sk-"}, alnum, 48, 48},
	{[]string{"sk_org_", "sk_live_", "sk_test_", "rk_org_", "rk_live_", "rk_test_"}, alnumU, 16, noMax},
	{[]string{"whsec_"}, sentrySet, 24, noMax},
	{[]string{"AIza"}, alnumUD, 35, 35},
	// Google's new API keys, and its OAuth tokens, some of which hold a dot.
	{[]string{"AQ.Ab"}, alnumUD, 30, noMax},
	{[]string{"ya29."}, alnumUDDot, 20, noMax},
	{[]string{"npm_"}, alnum, 36, 36},
	{[]string{"hf_"}, alnum, 34, 34},
	{[]string{"dop_v1_"}, lowerHexDig, 64, 64},
	// Added in round 3 (2026-10-29), in the reference's order.
	{[]string{"sk-or-v1-"}, lowerHexDig, 64, 64},
	{[]string{"gsk_"}, alnum, 52, 52},
	{[]string{"xapp-"}, alnumD, 10, noMax},
	{[]string{"shpat_", "shpca_", "shppa_", "shpss_"}, hexDig, 32, 32},
	{[]string{"SG."}, alnumUDDot, 66, 66},
	{[]string{"lin_api_"}, alnum, 40, 40},
	{[]string{"lin_oauth_"}, lowerHexDig, 64, 64},
	{[]string{"glsa_"}, alnumU, 32, noMax},
	{[]string{"dckr_pat_", "dckr_oat_"}, alnumUD, 20, noMax},
	{[]string{"pypi-AgEIcHlwaS5vcmc"}, alnumUD, 50, noMax},
	{[]string{"figd_"}, alnumUD, 30, noMax},
	{[]string{"r8_"}, alnum, 30, 40},
	{[]string{"xai-"}, alnum, 60, noMax},
	{[]string{"pplx-"}, alnum, 40, noMax},
	{[]string{"ATATT3"}, alnumUDEq, 50, noMax},
	{[]string{"PMAK-"}, lowerHexD, 59, 59},
	{[]string{"dp.pt.", "dp.st.", "dp.ct.", "dp.sa.", "dp.scim.", "dp.audit."}, alnum, 40, noMax},
	{[]string{"pul-"}, lowerHexDig, 40, 40},
	{[]string{"sntrys_"}, sentrySet, 50, noMax},
	{[]string{"sntryu_"}, lowerHexDig, 64, 64},
	{[]string{"dapi"}, lowerHexDig, 32, 32},
	{[]string{"doo_v1_", "dor_v1_"}, lowerHexDig, 64, 64},
	{[]string{"nfp_"}, alnum, 36, 36},
	{[]string{"sbp_"}, alnumU, 40, noMax},
	{[]string{"sb_secret_"}, alnumUD, 20, noMax},
	{[]string{"sk.eyJ"}, alnumUDDot, 30, noMax},
	{[]string{"sq0atp-", "sq0csp-"}, alnumUD, 22, noMax},
	{[]string{"hvs.", "hvb.", "hvr."}, alnumUD, 24, noMax},
	// Added 2026-12-02: Tailscale, every key type and the older untyped form.
	{[]string{"tskey-"}, alnumUD, 20, noMax},
	// Added 2026-12-22: Cloudflare gave its keys and tokens prefixes in 2026.
	{[]string{"cfk_", "cfut_", "cfat_", "cfoat_", "cfast_"}, alnumUD, 40, noMax},
}

// shapeMax is how much of a shape a stream must have before it can tell: the
// whole of one with a greatest length, and the shortest match of an open one,
// since the stream drops the rest of that as it comes. Taken from the list so
// the two cannot drift. What a stream holds back is never less than 259, as in
// 1.0 (one byte less), and its decoded view never less than the longest of these
// reads (shapeRead): a credential written with escapes is many times as long.
var shapeMax = max(259, shapeRead)

var shapeRead = func() int {
	n := 0
	for _, sh := range shapes {
		for _, p := range sh.prefixes {
			if sh.max == noMax {
				n = max(n, len(p)+sh.min)
			} else {
				n = max(n, len(p)+sh.max)
			}
		}
	}
	return n
}()

var credentialMark = []byte("[credential]")

// shapeByFirst lists, for each byte, the prefixes that start with it, in the
// order of shapes, so a byte no shape starts with costs one lookup and any other
// byte tries only its own few prefixes. Trying all 42 shapes at every letter
// that starts one made the scrub about thirty times slower (SPEC 16.15).
type shapePrefix struct {
	p  []byte
	sh *shape
}

var shapeByFirst = func() (t [256][]shapePrefix) {
	for i := range shapes {
		for _, p := range shapes[i].prefixes {
			if len(p) < 2 {
				panic("a shape prefix is shorter than two bytes")
			}
			t[p[0]] = append(t[p[0]], shapePrefix{[]byte(p), &shapes[i]})
		}
	}
	return
}()

// shapeAt gives the length of the credential shape that starts data, or 0.
func shapeAt(data []byte) int {
	n, _ := shapeOf(data)
	return n
}

// shapeOf is shapeAt with the shape it found.
func shapeOf(data []byte) (int, *shape) {
	if len(data) == 0 {
		return 0, nil
	}
	for _, sp := range shapeByFirst[data[0]] {
		// Every prefix is at least two bytes; the second is checked inline
		// because most words share a first letter with some prefix.
		if len(data) < 2 || data[1] != sp.p[1] || !bytes.HasPrefix(data, sp.p) {
			continue
		}
		n := 0
		for len(sp.p)+n < len(data) && n < sp.sh.max && sp.sh.set(data[len(sp.p)+n]) {
			n++
		}
		if n >= sp.sh.min {
			return len(sp.p) + n, sp.sh
		}
	}
	return 0, nil
}

// privateKey finds a PEM private key header: its base64 lines have no prefix to
// find them by, so the text holding one is withheld.
var privateKey = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----`)

// keyB64 is `PRIVATE KEY-----` as base64, standard and URL-safe, at all three
// alignments (only the characters whose six bits all come from it): Google's
// serviceAccounts.keys.create returns the new key file as `privateKeyData`, the
// base64 of JSON that holds `private_key`, and a Kubernetes Secret holds
// `tls.key` as the base64 of the PEM, so the header has no plain text there.
var keyB64 = func() [][]byte {
	var out [][]byte
	seen := map[string]bool{}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		for k := 0; k < 3; k++ {
			if e := b64Aligned(enc, []byte("PRIVATE KEY-----"), k); !seen[e] {
				seen[e] = true
				out = append(out, []byte(e))
			}
		}
	}
	return out
}()

// holdsShape says whether a credential shape starts anywhere in b. It is read
// on the decoded view of text whose shapes are already marked: one found there
// had an escape inside it (PHP writes `/` as `\/`, .NET `+` as `\u002B`), so
// the agent's parser would rebuild it, and the text is withheld.
func holdsShape(b []byte) bool {
	for i := range b {
		if shapeByFirst[b[i]] != nil && shapeAt(b[i:]) > 0 {
			return true
		}
	}
	return false
}

func holdsPrivateKey(b []byte) bool {
	if bytes.Contains(b, []byte("PRIVATE KEY-----")) && privateKey.Match(b) {
		return true
	}
	for _, e := range keyB64 {
		if bytes.Contains(b, e) {
			return true
		}
	}
	return false
}

type Scrubber struct {
	forms       []form
	byFirst     [256][]int
	starts      starts
	maxLen      int // of a form, or of what a stream needs of a shape
	longestForm int
	values      [][]byte
	vals        *valueIndex
	encodedVals *valueIndex
	flatVals    *valueIndex // the values as the flat view has them
	halfUndone  bool        // a value can hold an escape of its own, which a text can show half undone
	flatOnly    *valueIndex // those of them that are not values as they stand
	longestRead int         // characters in the longest value, or in its hex or base64, or in the longest shape
	inside      inside      // the values, and what is looked for in the flat view, without a &, a \ or a %
	spelled     speller     // the values with one
	spelledFlat speller     // those, as the flat view has them
	names       []string
	lower       *Scrubber // every form and value lowercased, for header names
	fold        bool      // this is the lowercase set: compare in any case
}

func jsEscBody(s string) string { q := jsString(s); return q[1 : len(q)-1] }

func uEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
	}
	return b.String()
}

func pctEncode(v []byte, keep string, upper, plus bool) string {
	var b strings.Builder
	for _, c := range v {
		switch {
		case isAlnum(c) || strings.IndexByte(keep, c) >= 0:
			b.WriteByte(c)
		case plus && c == ' ':
			b.WriteByte('+')
		default:
			h := hex.EncodeToString([]byte{c})
			if upper {
				h = strings.ToUpper(h)
			}
			b.WriteString("%" + h)
		}
	}
	return b.String()
}

func htmlSpecial(s, quote string) string {
	r := strings.NewReplacer("&", "&amp;", `"`, "&quot;", "'", quote, "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

func entityAll(s string, fmtS string) string {
	var b strings.Builder
	for _, r := range s {
		fmt.Fprintf(&b, fmtS, r)
	}
	return b.String()
}

func b64Aligned(enc *base64.Encoding, v []byte, k int) string {
	buf := append(make([]byte, k), v...)
	e := enc.EncodeToString(buf)
	start := (8*k + 5) / 6
	end := (8*k + 8*len(v)) / 6
	if end > len(e) {
		end = len(e)
	}
	if start >= end {
		return ""
	}
	return e[start:end]
}

// inLatin1 is latin1 undone: one byte for each character of s, all below U+0100.
func inLatin1(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		b = append(b, byte(r))
	}
	return string(b)
}

// formsOf lists the forms of a value that the scrub replaces (section 7.5).
// Where v is no UTF-8 (a spelling in one byte a character, see spellings), what
// escapes a character by its number writes the value itself, and is no form of it.
func formsOf(v []byte) []string {
	s, text := string(v), utf8.Valid(v)
	var out []string
	add := func(x string) { out = append(out, x) }
	if !text {
		s = latin1(s)
		add = func(x string) { out = append(out, inLatin1(x)) }
	}
	add(s)
	escs := []func(string) string{
		jsEscBody,
		func(x string) string { return strings.ReplaceAll(jsEscBody(x), "/", `\/`) },
		func(x string) string { return uEscape(jsEscBody(x)) },
		func(x string) string { return strings.ReplaceAll(uEscape(jsEscBody(x)), "/", `\/`) },
	}
	if !text {
		escs = escs[:2]
	}
	for _, e := range escs {
		add(e(s))
		add(e(e(s)))
		// The slash escaped by the inner writer (PHP) and not by the outer one.
		add(strings.ReplaceAll(e(e(s)), `\/`, "/"))
	}
	for _, keep := range []string{"-._~", "-_.!~*'()"} {
		for _, up := range []bool{true, false} {
			for _, plus := range []bool{false, true} {
				add(pctEncode(v, keep, up, plus))
			}
		}
	}
	for _, q := range []string{"&#039;", "&#39;", "&#x27;", "&apos;"} {
		add(htmlSpecial(s, q))
	}
	for _, f := range []string{"&#%d;", "&#x%x;", "&#x%X;", "&#X%x;", "&#X%X;"} {
		if text {
			add(entityAll(s, f))
		}
	}
	add(hex.EncodeToString(v))
	add(strings.ToUpper(hex.EncodeToString(v)))
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		add(enc.EncodeToString(v))
		raw := enc.WithPadding(base64.NoPadding)
		add(raw.EncodeToString(v))
		for k := 0; k < 3; k++ {
			add(b64Aligned(raw, v, k))
		}
	}
	if text {
		u := utf16.Encode([]rune(s))
		le := make([]byte, 0, 2*len(u))
		be := make([]byte, 0, 2*len(u))
		for _, c := range u {
			le = append(le, byte(c), byte(c>>8))
			be = append(be, byte(c>>8), byte(c))
		}
		add(string(le))
		add(string(be))
	}
	return out
}

// encodedFormsOf lists non-plain encodings (hex and base64 standard/URL-safe
// whole, unpadded, and 3-alignment cores) that can survive a composed outer
// escape (JSON `\/`, URL `%2F`/`%2B`/`%3D`, or MIME `\r\n` line wrapping).
func encodedFormsOf(v []byte) []string {
	var out []string
	seen := map[string]bool{}
	add := func(x string) {
		if len(x) >= 8 && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	hx := hex.EncodeToString(v)
	add(hx)
	add(strings.ToUpper(hx))
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		add(enc.EncodeToString(v))
		raw := enc.WithPadding(base64.NoPadding)
		add(raw.EncodeToString(v))
		for k := 0; k < 3; k++ {
			add(b64Aligned(raw, v, k))
		}
	}
	return out
}

// lineEnd reads the run of backslashes b starts with, and the letters after it
// that make it a line end or a tab, if any do.
func lineEnd(b []byte) (run, letters int) {
	for run < len(b) && b[run] == '\\' {
		run++
	}
	end := func(c byte) bool { return c == '9' || c|0x20 == 'a' || c|0x20 == 'd' }
	switch r := b[run:]; {
	case len(r) == 0:
	case r[0] == 'n' || r[0] == 'r' || r[0] == 't':
		return run, 1
	case len(r) >= 5 && string(r[:4]) == "u000" && end(r[4]):
		return run, 5
	case len(r) >= 3 && string(r[:2]) == "x0" && end(r[2]):
		return run, 3
	}
	return run, 0
}

// flatView is the flat view of a decoded one: without line ends and tabs, and
// without backslashes, each run of them together with what makes it a line end or
// a tab. JSON adds nothing but backslashes to a line end, a quote or a backslash,
// so JSON in JSON reads the same here however deep it is, and base64 in lines
// reads as one line.
func flatView(b []byte) []byte {
	i := bytes.IndexAny(b, leftOut)
	if i < 0 {
		return b
	}
	out := append(make([]byte, 0, len(b)), b[:i]...)
	for i < len(b) {
		switch c := b[i]; c {
		case '\\':
			run, letters := lineEnd(b[i:])
			i += run + letters
		case '\r', '\n', '\t':
			i++
		default:
			out = append(out, c)
			i++
		}
	}
	return out
}

// leftOut is what the flat view leaves out wherever it stands.
const leftOut = "\\\r\n\t"

// without is b without leftOut.
func without(b []byte) []byte {
	if bytes.IndexAny(b, leftOut) < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c != '\\' && c != '\r' && c != '\n' && c != '\t' {
			out = append(out, c)
		}
	}
	return out
}

// flatFirst is the flat view with the backslashes left out first, for JSON in JSON
// in HTML: a round reads `\\\&quot;` as a backslash and a `&` that has one of its
// own, and the quote is never read. Nil where it can show nothing more.
func flatFirst(b []byte) []byte {
	if bytes.IndexByte(b, '\\') < 0 {
		return nil
	}
	f := flatView(b)
	if !bytes.ContainsAny(f, "&%") {
		return nil
	}
	return flatView(decodedView(f))
}

// flatValues is what v can look like in a flat view. A round undone in the text
// undoes a `%41` in the value too, so a value that holds one is there after each
// round as well: with its backslashes read, with them left out, and with only its
// percent escapes or only its entities undone. A round is undone both ways, one kind
// of escape after the other and from the left. The first is v's own flat view.
func flatValues(v []byte) [][]byte {
	f := flatView(v)
	if !bytes.ContainsAny(v, `&\%`) {
		return [][]byte{f}
	}
	once := func(b []byte) []byte { return stripNUL(decodeRound(b)) }
	a, b := once(v), once(f)
	l, m := fromLeft(v), fromLeft(f)
	return [][]byte{f, flatView(a), flatView(once(a)), flatView(b), flatView(once(b)), flatView(stripNUL(pctDecode(f, false))), flatView(stripNUL(decodeHTML(f))),
		flatView(l), flatView(fromLeft(l)), flatView(m), flatView(fromLeft(m))}
}

// characters is how many characters t counts for in what a stream holds, a byte
// each as in the reference: those of its flat view, since what is left out there stands between a value's own
// characters in any number and length. A line end or a tab that stands there as
// such counts: a server may keep a stream open with bare line ends, and they must
// go through.
func characters(t []byte) int {
	n := len(flatView(decodedView(t)))
	if f := flatFirst(t); f != nil {
		n = min(n, len(f))
	}
	return n + bytes.Count(t, []byte{'\n'}) + bytes.Count(t, []byte{'\r'}) + bytes.Count(t, []byte{'\t'})
}

func newScrubber(keys []*Key) *Scrubber { return scrubberOf(keys, true) }

// windows1252 has the characters for the bytes 80 to 9F.
var windows1252 = [32]rune{0x20ac, 0x81, 0x201a, 0x192, 0x201e, 0x2026, 0x2020, 0x2021, 0x2c6, 0x2030, 0x160, 0x2039, 0x152, 0x8d, 0x17d, 0x8f,
	0x90, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x2dc, 0x2122, 0x161, 0x203a, 0x153, 0x9d, 0x17e, 0x178}

// spellings is v, and the other ways a value past ASCII is spelled. A server that
// reads the UTF-8 bytes as Latin-1 (Node and Python do so with headers) or as
// Windows-1252 (what browsers and MySQL call latin1) makes `Ã©` of `é`, and one
// that answers in one of those two writes `é` as the one byte E9. An echo writes
// that, and the rest of the value as it is, so each such spelling is looked for
// as v itself is.
//
// A value of several lines counts with each of its line ends as LF and as CR LF
// too: a program that prints it may write either.
func spellings(v []byte) (out [][]byte) {
	each := [][]byte{v}
	if bytes.IndexAny(v, "\r\n") >= 0 {
		lf := bytes.ReplaceAll(bytes.ReplaceAll(v, []byte("\r\n"), []byte("\n")), []byte("\r"), []byte("\n"))
		each = append(each, lf, bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n")))
	}
	for i, e := range each {
		if !slices.ContainsFunc(each[:i], func(o []byte) bool { return bytes.Equal(o, e) }) {
			out = append(out, pastASCII(e)...)
		}
	}
	return out
}

func pastASCII(v []byte) [][]byte {
	out := [][]byte{v}
	if !slices.ContainsFunc(v, func(c byte) bool { return c >= 0x80 }) {
		return out
	}
	add := func(b []byte) {
		if !slices.ContainsFunc(out, func(o []byte) bool { return bytes.Equal(o, b) }) {
			out = append(out, b)
		}
	}
	var windows []byte
	for _, c := range v {
		if r := rune(c); c >= 0x80 && c < 0xa0 {
			windows = utf8.AppendRune(windows, windows1252[c-0x80])
		} else {
			windows = utf8.AppendRune(windows, r)
		}
	}
	add([]byte(latin1(string(v))))
	add(windows)
	if !utf8.Valid(v) {
		return out
	}
	// Only where every character has a byte there.
	var l1, w []byte
	inL1, inW := true, true
	for _, r := range string(v) {
		inL1 = inL1 && r < 0x100
		l1 = append(l1, byte(r))
		if i := slices.Index(windows1252[:], r); i >= 0 {
			r = rune(0x80 + i)
		} else {
			inW = inW && r < 0x100 && (r < 0x80 || r >= 0xa0)
		}
		w = append(w, byte(r))
	}
	if inL1 {
		add(l1)
	}
	if inW {
		add(w)
	}
	return out
}

// valuesOf lists what is looked for of k: its value, a minted site's tokens and
// rotated-out values (section 7.5), each in all its spellings unless plain.
func valuesOf(k *Key, plain bool) (out [][]byte) {
	for _, v := range slices.Concat([]secret{k.value}, k.minted, k.retired) {
		if plain {
			out = append(out, []byte(v))
		} else {
			out = append(out, spellings([]byte(v))...)
		}
	}
	return out
}

// scrubberOf is newScrubber; without inner it does not look for values that hold
// another key's value (innerScrubber), nor for other spellings of a value.
func scrubberOf(keys []*Key, inner bool) *Scrubber {
	var forms []form
	var values [][]byte
	var encoded [][]byte
	var names []string
	for _, k := range keys {
		rep := []byte("[secret " + k.Name + "]")
		for _, vb := range valuesOf(k, !inner) {
			values = append(values, vb)
			names = append(names, k.Name)
			for _, f := range formsOf(vb) {
				forms = append(forms, form{b: []byte(f), rep: rep})
			}
			for _, e := range encodedFormsOf(vb) {
				encoded = append(encoded, []byte(e))
			}
		}
	}
	lf := make([]form, len(forms))
	for i, f := range forms {
		lf[i] = form{b: lowerASCII(f.b), rep: f.rep}
	}
	lv := make([][]byte, len(values))
	for i, v := range values {
		lv[i] = lowerASCII(v)
	}
	le := make([][]byte, len(encoded))
	for i, e := range encoded {
		le[i] = lowerASCII(e)
	}
	lower := buildScrubber(lf, lv, le, names)
	lower.fold = true
	for i, v := range values[:len(values):len(values)] {
		if !inner {
			break
		}
		if in := innerScrubber(keys, v); in != nil {
			for _, e := range encodedFormsOf(v) {
				encoded = append(encoded, in.withMarks([]byte(e)))
			}
			values, names = append(values, in.withMarks(v)), append(names, names[i])
		}
	}
	sc := buildScrubber(forms, values, encoded, names)
	sc.lower = lower
	return sc
}

// innerScrubber marks the other values that v holds; nil when it holds none.
// Of a value with another key's value in it (`id:secret`, where `id` is a key
// too), the inner one can be marked where the outer one cannot. The outer one is
// there with that mark in it then, so what the marks leave of it is looked for
// too.
func innerScrubber(keys []*Key, v []byte) *Scrubber {
	var held []*Key
	for _, k := range keys {
		for _, o := range valuesOf(k, false) {
			if len(o) > 0 && len(o) < len(v) && bytes.Contains(v, o) {
				held = append(held, &Key{Name: k.Name, value: secret(o)})
			}
		}
	}
	if held == nil {
		return nil
	}
	return scrubberOf(held, false)
}

// withMarks is v with every form in it marked, and no shape.
func (sc *Scrubber) withMarks(v []byte) []byte {
	out, forms, _ := sc.marked(v, nil)
	return orElse(forms, out)
}

func buildScrubber(all []form, values [][]byte, encoded [][]byte, names []string) *Scrubber {
	sc := &Scrubber{values: values, names: names, longestRead: shapeRead}
	seen := map[string]bool{}
	for _, f := range all {
		if utf8.RuneCount(f.b) < 8 && len(f.b) < 8 || seen[string(f.b)] {
			continue
		}
		seen[string(f.b)] = true
		sc.forms = append(sc.forms, f)
	}
	sort.SliceStable(sc.forms, func(i, j int) bool { return len(sc.forms[i].b) > len(sc.forms[j].b) })
	for i, f := range sc.forms {
		sc.byFirst[f.b[0]] = append(sc.byFirst[f.b[0]], i)
		sc.starts.add(f.b)
		sc.maxLen = max(sc.maxLen, len(f.b))
	}
	sc.longestForm = sc.maxLen
	sc.maxLen = max(sc.maxLen, shapeMax)
	sc.vals = newValueIndex(values)
	sc.encodedVals = newValueIndex(encoded)
	var plain, odd [][]byte
	for _, v := range values {
		if bytes.ContainsAny(v, `&\%`) {
			odd = append(odd, v)
		} else if len(v) > 0 {
			plain = append(plain, v)
		}
	}
	for _, v := range append(append([][]byte(nil), values...), encoded...) {
		sc.longestRead = max(sc.longestRead, len(v))
	}
	var flat, only, flatOdd [][]byte
	flatInside := encoded[:len(encoded):len(encoded)]
	had := map[string]bool{}
	for _, v := range values {
		sc.halfUndone = sc.halfUndone || bytes.ContainsAny(v, `&\%`)
		for i, f := range flatValues(v) {
			if i == 0 && len(f) >= 8 && bytes.ContainsAny(f, `&%`) {
				flatOdd = append(flatOdd, v)
			}
			if len(f) < 8 || had[string(f)] {
				continue
			}
			had[string(f)] = true
			flat = append(flat, f)
			if i > 0 || len(f) < len(v) {
				only = append(only, f)
			}
			if !bytes.ContainsAny(f, `&%`) {
				flatInside = append(flatInside, f)
			}
		}
	}
	sc.flatVals, sc.flatOnly = newValueIndex(flat), newValueIndex(only)
	sc.inside, sc.spelled = newInside(plain, flatInside), newSpeller(odd, false)
	sc.spelledFlat = newSpeller(flatOdd, true)
	return sc
}

// meaning is what a character or an escape at one place stands for, in bytes,
// and where it ends. letter is the other reading of `\n` and the like, since a
// program may put a backslash before any character; nil without one.
type meaning struct {
	is     []byte
	end    int
	letter []byte
}

// oneByte holds each byte once, so that a meaning of one needs no memory.
var oneByte = func() (t [256]byte) {
	for i := range t {
		t[i] = byte(i)
	}
	return
}()

// meansRune is a meaning of one character. NUL stands for nothing.
func meansRune(r rune, end int) meaning {
	switch {
	case r == 0:
		return meaning{end: end}
	case r < utf8.RuneSelf:
		return meaning{is: oneByte[r : r+1], end: end}
	}
	return meaning{is: utf8.AppendRune(nil, r), end: end}
}

// escapeAt reads the escape that starts at b[p].
func escapeAt(b []byte, p int) (m meaning, ok bool) {
	b = b[p:]
	if len(b) < 2 {
		return m, false
	}
	switch b[0] {
	case '&':
		s, n := decodeEntity(b)
		if n == 0 {
			return m, false
		}
		if len(s) == 1 {
			return meansRune(rune(s[0]), p+n), true
		}
		return meaning{is: []byte(s), end: p + n}, true
	case '%':
		if len(b) < 3 {
			return m, false
		}
		h, ok1 := unhex(b[1])
		l, ok2 := unhex(b[2])
		if !ok1 || !ok2 {
			return m, false
		}
		if c := h<<4 | l; c != 0 {
			return meaning{is: oneByte[c : int(c)+1], end: p + 3}, true
		}
		return meaning{end: p + 3}, true
	case '\\':
		c, n := b[1], 0
		switch c {
		case '0':
			return meaning{end: p + 2}, true
		case 'n', 'r', 't', 'b', 'f':
			is := backslashChar[c]
			return meaning{is: oneByte[is : int(is)+1], end: p + 2, letter: oneByte[c : int(c)+1]}, true
		case 'u', 'U':
			n = 6
		case 'x', 'X':
			n = 4
		}
		if n > 0 && len(b) >= n {
			r := rune(0)
			for _, d := range b[2:n] {
				h, ok := unhex(d)
				if !ok {
					return meaning{is: oneByte[c : int(c)+1], end: p + 2}, true
				}
				r = r<<4 | rune(h)
			}
			// A character past U+FFFF is two of them in JSON.
			if n == 6 && utf16.IsSurrogate(r) && len(b) >= 12 && b[6] == '\\' && b[7]|0x20 == 'u' && allHex(b[8:12]) {
				low, _ := strconv.ParseUint(string(b[8:12]), 16, 16)
				if two := utf16.DecodeRune(r, rune(low)); two != utf8.RuneError {
					return meansRune(two, p+12), true
				}
			}
			return meansRune(r, p+n), true
		}
		return meaning{is: oneByte[c : int(c)+1], end: p + 2}, true
	}
	return m, false
}

// openEscape is how many bytes at the end of b begin an escape that may go on.
func openEscape(b []byte) int {
	for n := 1; n <= escapeMost && n <= len(b); n++ {
		t := b[len(b)-n:]
		switch t[0] {
		case '%':
			if n == 1 || n == 2 && isHex(t[1]) {
				return n
			}
			return 0
		case '\\':
			if n == 1 || t[1]|0x20 == 'u' && n < 6 && allHex(t[2:]) || t[1]|0x20 == 'x' && n < 4 && allHex(t[2:]) {
				return n
			}
			return 0
		case '&':
			if n == 1 || t[1] != '#' && n <= 9 {
				return n
			}
			if t[1] != '#' {
				return 0
			}
			if n > 2 && t[2]|0x20 == 'x' {
				t = t[1:]
			} else if bytes.ContainsAny(t[2:], "abcdefABCDEF") {
				return 0
			}
			if allHex(t[2:]) {
				return n
			}
			return 0
		}
		if !isAlnum(t[0]) && t[0] != '#' {
			return 0
		}
	}
	return 0
}

func allHex(b []byte) bool {
	for _, c := range b {
		if !isHex(c) {
			return false
		}
	}
	return true
}

func startsEscape(b []byte) bool { return len(b) == 1 && (b[0] == '\\' || b[0] == '%' || b[0] == '&') }

// escapeMost is the most characters an escape has: an entity with fewer zeros
// than paddedEntity allows.
const escapeMost = 44

// escapeGoesOn says whether an escape that begins with t may go on with one more
// character.
func escapeGoesOn(t []byte) bool {
	switch {
	case t[0] == '%':
		return len(t) < 3
	case t[0] == '&':
		return len(t) < 2 || len(t) < escapeMost && (t[len(t)-1] == '#' || isAlnum(t[len(t)-1]))
	case len(t) < 2:
		return true
	}
	return t[1]|0x20 == 'u' && len(t) < 6 || t[1]|0x20 == 'x' && len(t) < 4
}

// escapesAt is escapeAt, and the escape that starts there once those in it are
// undone: `%5Cu0061` stands for `\u0061`, and that for `a`; `%%36%31` for
// `%61`.
func escapesAt(b []byte, p int) (one, two meaning, has1, has2 bool) {
	one, has1 = escapeAt(b, p)
	if has1 && !startsEscape(one.is) {
		return one, two, true, false
	}
	var tbuf [escapeMost + 8]byte
	var ebuf [escapeMost + 8]int
	text, ends, at := append(tbuf[:0], b[p]), append(ebuf[:0], p+1), p+1
	if has1 {
		text, ends, at = append(tbuf[:0], one.is...), append(ebuf[:0], one.end), one.end
	}
	for at < len(b) && escapeGoesOn(text) {
		m, ok := escapeAt(b, at)
		if !ok {
			m = meaning{is: b[at : at+1], end: at + 1}
		}
		at = m.end
		text = append(text, m.is...)
		for range m.is {
			ends = append(ends, at)
		}
	}
	if m, ok := escapeAt(text, 0); ok {
		two, has2 = meaning{m.is, ends[m.end-1], m.letter}, true
	}
	return one, two, has1, has2
}

// lastAt is what the escape at p stands for with every escape in it undone.
func lastAt(b []byte, p int) (meaning, bool) {
	one, two, has1, has2 := escapesAt(b, p)
	if has2 {
		return two, true
	}
	return one, has1
}

// inside finds values from every place inside an escape on. Text right before a
// value can end in the start of an escape (%4, &#x, \u00), which then takes the
// first characters of the value with it, and the rest would go out (16.15). A
// value counts only when the whole of it is there, and the work done depends on
// the text alone: an answer, or a time, that depends on a part of a value tells
// a caller whether a guess at that part is right.
//
// It finds values without a &, a \ or a %: from such a place on their characters
// are read in one way only, and within a few of them the reading goes on as that
// of the whole text does. What is read there is compared by its hash, of each
// length a value has, so that nothing of a value is looked at before all of it
// fits.
type inside struct {
	plain, encoded lengths
	most           int
	pow            []uint64
}

// lengths is the lengths some values have, the values by their hash, and a bit
// for each hash, which rules nearly every place out.
type lengths struct {
	ns   []int
	of   map[uint64][][]byte
	some []uint64
	// The same for the first w characters of each, eight or the shortest: a
	// place takes one look and not one for each length.
	first []uint64
	w     int
}

const someBits = 18

var nothing = [][]byte{[]byte("%00"), []byte(`\u0000`), []byte(`\x00`), []byte("&#0;")}

// something is text without NUL, raw or as a long run of one escape: one of the
// run reads the same, from inside it too.
func something(text []byte) []byte {
	b := stripNUL(text)
	for _, z := range nothing {
		two := append(z[:len(z):len(z)], z...)
		i := bytes.Index(b, two)
		if i < 0 {
			continue
		}
		out := make([]byte, 0, len(b))
		for ; i >= 0; i = bytes.Index(b, two) {
			out = append(out, b[:i+len(z)]...)
			for b = b[i+len(z):]; bytes.HasPrefix(b, z); b = b[len(z):] {
			}
		}
		b = append(out, b...)
	}
	return b
}

var hashBase = rand.Uint64() | 1

// hashes is the hash of the first characters of b, for each number of them.
func hashes(b []byte) []uint64 {
	h := make([]uint64, len(b)+1)
	for i, c := range b {
		h[i+1] = h[i]*hashBase + uint64(c)
	}
	return h
}

func newInside(plain, encoded [][]byte) inside {
	in := inside{}
	for i, list := range [][][]byte{plain, encoded} {
		l := lengths{of: map[uint64][][]byte{}, some: make([]uint64, 1<<someBits/64), first: make([]uint64, 1<<someBits/64), w: 8}
		for _, v := range list {
			l.w = min(l.w, len(v))
		}
		for _, v := range list {
			hs := hashes(v)
			w := hs[l.w] >> (64 - someBits)
			l.first[w/64] |= 1 << (w % 64)
			in.most = max(in.most, len(v))
			if !slices.Contains(l.ns, len(v)) {
				l.ns = append(l.ns, len(v))
			}
			h := hs[len(v)]
			l.of[h] = append(l.of[h], v)
			l.some[h>>(64-someBits)/64] |= 1 << (h >> (64 - someBits) % 64)
		}
		if i == 0 {
			in.plain = l
		} else {
			in.encoded = l
		}
	}
	in.pow = make([]uint64, in.most+1)
	in.pow[0] = 1
	for i := 1; i <= in.most; i++ {
		in.pow[i] = in.pow[i-1] * hashBase
	}
	return in
}

// view is a text with its escapes undone, as one list of values is looked for in
// it; at gives a place in it for a place in the text as it is.
type view struct {
	l    *lengths
	d    []byte
	h    []uint64
	of   []byte  // in a flat view, what it was made of
	gone []int32 // and how many characters are left out before each place
}

func (v *view) at(i int) int {
	if v.gone == nil {
		return i
	}
	return i - int(v.gone[i])
}

// past is where the letters end that a flat view leaves out at i.
func (v *view) past(i int) int {
	for v.gone != nil && i < len(v.of) && v.gone[i+1] > v.gone[i] && strings.IndexByte(leftOut, v.of[i]) < 0 {
		i++
	}
	return i
}

// in says whether a value is read in text from inside an escape on, or an
// encoded value in its flat view. It also gives the text with its escapes undone
// from the left, nil without any, and the same with `\n` and the like read as the
// letter, nil without such an escape.
func (in *inside) in(text []byte, fold bool) (d, letters []byte, found bool) {
	if in.most == 0 {
		return nil, nil, false
	}
	b := something(text)
	low := func(m []byte) []byte {
		if fold {
			return lowerASCII(m)
		}
		return m
	}
	// The escapes in the text: where each starts and ends, and where the reading
	// goes on after it.
	type escape struct{ from, to, then int }
	var escapes []escape
	at := 0
	d = make([]byte, 0, len(b))
	for p := 0; p < len(b); p++ {
		if !startsEscape(b[p : p+1]) {
			continue
		}
		// %20 and the like, which most escapes are, without a look for more.
		if b[p] == '%' && p+2 < len(b) && isHex(b[p+1]) && isHex(b[p+2]) {
			h, _ := unhex(b[p+1])
			l, _ := unhex(b[p+2])
			if c := h<<4 | l; c != 0 && c != '%' && c != '\\' && c != '&' {
				if fold && c >= 'A' && c <= 'Z' {
					c |= 0x20
				}
				d = append(append(d, b[at:p]...), c)
				if letters != nil {
					letters = append(append(letters, b[at:p]...), c)
				}
				at = p + 3
				escapes = append(escapes, escape{p, at, len(d)})
				p = at - 1
				continue
			}
		}
		if m, ok := lastAt(b, p); ok {
			if m.letter != nil && letters == nil {
				letters = append(make([]byte, 0, len(b)), d...)
			}
			if letters != nil {
				letters = append(append(letters, b[at:p]...), low(orElse(m.letter, m.is))...)
			}
			d = append(append(d, b[at:p]...), low(m.is)...)
			at = m.end
			escapes = append(escapes, escape{p, at, len(d)})
			p = at - 1
		}
	}
	if len(escapes) == 0 {
		return nil, nil, false
	}
	d = append(d, b[at:]...)
	if letters != nil {
		letters = append(letters, b[at:]...)
	}
	views := [2]view{{l: &in.plain, d: d, h: hashes(d)}}
	views[1] = view{l: &in.encoded, d: d, h: views[0].h}
	if bytes.IndexAny(d, leftOut) >= 0 {
		gone, starts := make([]int32, len(d)+1), [][2]int(nil)
		for i, n := 0, int32(0); i < len(d); {
			to := i
			switch d[i] {
			case '\\':
				run, more := lineEnd(d[i:])
				if to = i + run + more; more > 0 {
					starts = append(starts, [2]int{i + run, to})
				}
			case '\r', '\n', '\t':
				to = i + 1
			default:
				i++
				gone[i] = n
			}
			for i < to {
				n++
				i++
				gone[i] = n
			}
		}
		flat := flatView(d)
		views[1] = view{l: &in.encoded, d: flat, h: hashes(flat), of: d, gone: gone}
		// A value can start with those letters: a backslash right before its base64
		// makes a line end of an `n`.
		for _, s := range starts {
			if in.startsIn(&views[1], d[s[0]:s[1]], s[1]-s[0], views[1].at(s[1])) {
				return d, letters, true
			}
		}
	}
	var head []byte
	for j, e := range escapes {
		plain := true
		for p := e.from + 1; plain && p < e.to; p++ {
			c := b[p]
			plain = c != '\\' && c != '%' && c != '&' && c != '\r' && c != '\n' && c != '\t'
		}
		// Mostly the rest of an escape is a few characters that stand for
		// themselves. It can also be a number with any count of zeros, so the
		// hash goes along from its end, no further than a value is long: read
		// again from each place on, 200 KB of zeros took 5 seconds (16.15). leaks
		// turns such a number away first; this does not rely on it.
		if plain {
			for i := range views {
				v, rest := &views[i], b[e.from+1:e.to]
				if len(rest) >= 8 && in.within(v.l, rest) || in.startsIn(v, rest, len(rest), v.at(e.then)) {
					return d, letters, true
				}
				// Where the reading goes on at letters the flat view leaves out, with
				// them too: `%255` and then `Cn`.
				if on := v.past(e.then); on > e.then {
					head = append(append(head[:0], rest[max(0, len(rest)-in.most):]...), d[e.then:on]...)
					if in.startsIn(v, head, len(head)-(on-e.then), v.at(on)) {
						return d, letters, true
					}
				}
			}
			continue
		}
		for a := e.from + 1; a < e.to; a++ {
			head = head[:0]
			on := len(d)
			for p, t := a, j; len(head) <= in.most; {
				for t < len(escapes) && escapes[t].to <= p {
					t++
				}
				if t > j && (t == len(escapes) || p <= escapes[t].from) {
					on = escapes[t-1].then + p - escapes[t-1].to
					break
				}
				m, ok := meaning{is: b[p : p+1], end: p + 1}, true
				if startsEscape(m.is) {
					m, ok = lastAt(b, p)
				}
				if !ok || startsEscape(m.is) {
					break // no value here has such a character
				}
				head = append(head, low(m.is)...)
				p = m.end
			}
			for i := range views {
				v, h := &views[i], head
				if v.gone != nil {
					h = without(h)
				}
				hs := hashes(h)
				if in.goesOn(v, h, hs[len(h)], v.at(on), hs) {
					return d, letters, true
				}
				if to := v.past(on); to > on {
					h = append(h[:len(h):len(h)], d[on:to]...)
					hs = hashes(h)
					if in.goesOn(v, h, hs[len(h)], v.at(to), hs) {
						return d, letters, true
					}
				}
			}
		}
	}
	return d, letters, false
}

// startsIn says whether a value starts at one of the first m places of head and
// goes on at on, where head ends.
func (in *inside) startsIn(v *view, head []byte, m, on int) bool {
	hash := uint64(0)
	for a := len(head) - 1; a >= 0 && len(head)-a <= in.most; a-- {
		hash += uint64(head[a]) * in.pow[len(head)-1-a]
		if a < m && in.goesOn(v, head[a:], hash, on, nil) {
			return true
		}
	}
	return false
}

// within says whether a value is there whole in t, the rest of an escape.
func (in *inside) within(l *lengths, t []byte) bool {
	if len(l.ns) == 0 {
		return false
	}
	h := hashes(t)
	for a := 0; a+l.w <= len(t); a++ {
		w := (h[a+l.w] - h[a]*in.pow[l.w]) >> (64 - someBits)
		if l.first[w/64]>>(w%64)&1 == 0 {
			continue
		}
		for _, n := range l.ns {
			if a+n > len(t) {
				continue
			}
			x := h[a+n] - h[a]*in.pow[n]
			if l.some[x>>(64-someBits)/64]>>(x>>(64-someBits)%64)&1 == 0 {
				continue
			}
			for _, v := range l.of[x] {
				if bytes.Equal(v, t[a:a+n]) {
					return true
				}
			}
		}
	}
	return false
}

// goesOn says whether a value starts with head, whose hash is hash, and goes on
// at on. One that ends before head does is looked for in hs, the hashes of the
// starts of head.
func (in *inside) goesOn(v *view, head []byte, hash uint64, on int, hs []uint64) bool {
	k, from := len(head), hash-v.h[on]
	if rest := v.l.w - k; rest >= 0 {
		if on+rest > len(v.d) {
			return false
		}
		w := (from*in.pow[rest] + v.h[on+rest]) >> (64 - someBits)
		if v.l.first[w/64]>>(w%64)&1 == 0 {
			return false
		}
	}
	for _, n := range v.l.ns {
		rest := n - k
		if on+rest > len(v.d) || rest < 0 && hs == nil {
			continue
		}
		var x uint64
		if rest < 0 {
			x = hs[n]
		} else {
			x = from*in.pow[rest] + v.h[on+rest]
		}
		if v.l.some[x>>(64-someBits)/64]>>(x>>(64-someBits)%64)&1 == 0 {
			continue
		}
		for _, w := range v.l.of[x] {
			if len(w) == n && bytes.Equal(w[:min(n, k)], head[:min(n, k)]) && (rest <= 0 || bytes.Equal(w[k:], v.d[on:on+rest])) {
				return true
			}
		}
	}
	return false
}

// speller finds the values that do hold a &, a \ or a %, which undoing every
// escape in a text is not enough to find: it is itself read as part of an escape
// (a \ and then the %6d that stands for an m). They are read from every place
// on, each character as it is, as an escape or as an escape of one, and what
// decodes to nothing between them left out: a bit for each character of each
// value says whether the value was read that far, and every step moves all of
// them.
//
// flat: the values are as the flat view has them, and what is left out there is
// passed over in the text too. The letter of a line end is read both ways, so a
// second half of the bits says how far each value was read before a backslash.
// The letter an escape starts with ends no value (own) unless a backslash stands
// before it in the value too: what comes before `\x71` would be a guess at all
// but the last letter of a value that ends in x, and get an answer.
type speller struct {
	flat             bool
	first, last, own []uint64
	by               [256][]uint64
}

func newSpeller(values [][]byte, flat bool) speller {
	sp := speller{flat: flat}
	as := values
	if flat {
		as = make([][]byte, len(values))
		for i, v := range values {
			as[i] = flatView(v)
		}
	}
	all := bytes.Join(as, nil)
	bits := func() []uint64 { return make([]uint64, (len(all)+63)/64) }
	set := func(b []uint64, i int) { b[i/64] |= 1 << (i % 64) }
	sp.first, sp.last, sp.own = bits(), bits(), bits()
	for i := range sp.by {
		sp.by[i] = bits()
	}
	for i, c := range all {
		set(sp.by[c], i)
	}
	at := 0
	for i, v := range as {
		set(sp.first, at)
		at += len(v)
		set(sp.last, at-1)
		if c := v[len(v)-1]; !letter(c) || bytes.Contains(values[i], []byte{'\\', c}) {
			set(sp.own, at-1)
		}
	}
	return sp
}

func letter(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' }

// step reads one more character, and says whether a value ended with it: one of
// ends, which is last or own.
func (sp *speller) step(b []uint64, c byte, ends []uint64) bool {
	by := sp.by[c]
	b, before := b[:len(sp.first)], b[len(sp.first):]
	if sp.flat {
		switch c {
		case '\\':
			copy(before, b)
			return false
		case '\r', '\n', '\t':
			clear(before)
			return false
		}
	}
	var carry, end uint64
	for i, w := range b {
		b[i] = (w<<1 | carry | sp.first[i]) & by[i]
		carry = w >> 63
		end |= b[i] & ends[i]
	}
	if sp.flat {
		if c == 'n' || c == 'r' || c == 't' {
			for i, w := range before {
				b[i] |= w
			}
		}
		clear(before)
	}
	return end != 0
}

func (sp *speller) in(text []byte, fold bool) bool {
	if len(sp.first) == 0 {
		return false
	}
	size := len(sp.first)
	if sp.flat {
		size *= 2
	}
	t, b, later := something(text), make([]uint64, size), map[int][]uint64{}
	var free [][]uint64
	join := func(a, o []uint64) {
		for i := range a {
			a[i] |= o[i]
		}
	}
	ends := sp.last
	for p := range t {
		here := ends
		ends = sp.last
		if len(later) > 0 {
			if got := later[p]; got != nil {
				join(b, got)
				delete(later, p)
				free = append(free, got)
			}
		}
		if startsEscape(t[p : p+1]) {
			one, two, has1, has2 := escapesAt(t, p)
			if sp.flat && (has1 || has2) && t[p] == '\\' {
				ends = sp.own
			}
			for i, m := range [2]meaning{one, two} {
				if i == 0 && !has1 || i == 1 && !has2 {
					continue
				}
				for r, is := range [2][]byte{m.is, m.letter} {
					if r == 1 && is == nil {
						continue
					}
					var o []uint64
					if n := len(free); n > 0 {
						o, free = free[n-1], free[:n-1]
					} else {
						o = make([]uint64, len(b))
					}
					copy(o, b)
					if fold {
						is = lowerASCII(is)
					}
					for _, c := range is {
						if sp.step(o, c, sp.last) {
							return true
						}
					}
					if l := later[m.end]; l != nil {
						join(l, o)
						free = append(free, o)
					} else {
						later[m.end] = o
					}
				}
			}
		}
		if sp.step(b, t[p], here) {
			return true
		}
	}
	return false
}

// starts says for a place in a text whether one of a set of strings of eight
// bytes or more can start there: it holds a bit for the hash of the first eight
// bytes of each. Most places are passed over without comparing anything, however
// many keys there are, and no place where fewer than eight are right takes longer
// than another: a filter by the first byte, or the first four, let a caller
// find the start of a value by the time a text full of guesses takes (16.15).
type starts [1 << 16 / 64]uint64

const startLen = 8

func (st *starts) add(b []byte) {
	h := startHash(b)
	st[h>>6] |= 1 << (h & 63)
}

// at needs eight bytes of b.
func (st *starts) at(b []byte) bool {
	h := startHash(b)
	return st[h>>6]&(1<<(h&63)) != 0
}

func startHash(b []byte) uint64 { return binary.LittleEndian.Uint64(b) * startBase >> 48 }

// startBase is another one in every process, so which texts share a hash is not known.
var startBase = rand.Uint64() | 1

// valueIndex finds any of a set of values in text in one pass, as the forms
// are found. Values of less than eight bytes are looked for one by one.
type valueIndex struct {
	starts  starts
	byFirst [256][][]byte
	short   [][]byte
	long    bool
}

func newValueIndex(values [][]byte) *valueIndex {
	vi := &valueIndex{}
	for _, v := range values {
		if len(v) < startLen {
			vi.short = append(vi.short, v)
			continue
		}
		vi.starts.add(v)
		vi.byFirst[v[0]] = append(vi.byFirst[v[0]], v)
		vi.long = true
	}
	return vi
}

func (vi *valueIndex) in(text []byte) bool {
	for _, v := range vi.short {
		if bytes.Contains(text, v) {
			return true
		}
	}
	for i := 0; vi.long && i+startLen <= len(text); i++ {
		if !vi.starts.at(text[i:]) {
			continue
		}
		for _, v := range vi.byFirst[text[i]] {
			if bytes.HasPrefix(text[i:], v) {
				return true
			}
		}
	}
	return false
}

// formAt gives the longest form that starts at data[i], or nil. Every form is
// eight bytes or more.
func (sc *Scrubber) formAt(data []byte, i int) *form {
	if i+startLen > len(data) || !sc.starts.at(data[i:]) {
		return nil
	}
	for _, fi := range sc.byFirst[data[i]] {
		if bytes.HasPrefix(data[i:], sc.forms[fi].b) {
			return &sc.forms[fi]
		}
	}
	return nil
}

// mark is one thing the scrub replaces: data[at:end] by rep.
type mark struct {
	at, end int
	rep     []byte
	shape   bool            // a credential shape, not a form
	clash   bool            // another key's form starts inside this one and goes on past it
	more    func(byte) bool // an open shape that reaches sure: which bytes go on with it
	hold    bool            // too little is there to tell what starts at at
}

// next finds the first mark that starts at from or after it and before limit.
// Forms come first, wherever they start: a shape ends where a form in it starts,
// and is none if too little is left. In one pass from the left, a shape that
// started in the text right before a value took the value's first characters with
// it and left the rest readable (16.15). For the same reason text in which
// another key's form starts inside a form and goes on past its end is a clash:
// it is withheld. A form that starts before sure is whole in data; a stream
// passes less than its length, and where that is too little to tell, hold says
// that the text from at on must wait.
func (sc *Scrubber) next(data []byte, from, limit, sure int) (m mark, ok bool) {
	for i := from; i < limit; i++ {
		if f := sc.formAt(data, i); f != nil {
			m = mark{at: i, end: i + len(f.b), rep: f.rep}
			if m.end > sure {
				return mark{at: i, hold: true}, true
			}
			for j := i + 1; j < m.end && !m.clash; j++ {
				g := sc.formAt(data, j)
				m.clash = g != nil && j+len(g.b) > m.end && !bytes.Equal(g.rep, f.rep)
			}
			return m, true
		}
		if sc.fold || shapeByFirst[data[i]] == nil {
			continue
		}
		n, sh := shapeOf(data[i:])
		if n == 0 {
			continue
		}
		edge := i + 1
		for edge < min(i+n, sure) && sc.formAt(data, edge) == nil {
			edge++
		}
		if edge < i+n {
			whole := edge < sure // a form starts at edge
			if n, sh = shapeOf(data[i:edge]); n == 0 && whole {
				continue
			} else if n == 0 {
				return mark{at: i, hold: true}, true
			}
		}
		m = mark{at: i, end: i + n, rep: credentialMark, shape: true}
		if m.end == sure && sh.max == noMax {
			m.more = sh.set
		}
		return m, true
	}
	return m, false
}

// marked is data with everything marked, and with only the forms marked: a
// value in an encoding only the decoded view reads may have lost its first
// characters to a shape, so values are looked for in the text before that. forms
// is nil when no shape was marked, since it is the same text then. fd, when not
// nil, records what was found.
func (sc *Scrubber) marked(data []byte, fd *found) (out, forms []byte, clash bool) {
	out = make([]byte, 0, len(data))
	at := 0
	for {
		m, ok := sc.next(data, at, len(data), len(data))
		if !ok {
			break
		}
		if m.shape && forms == nil {
			forms = append(make([]byte, 0, len(data)), out...)
		}
		out = append(append(out, data[at:m.at]...), m.rep...)
		if m.shape {
			forms = append(forms, data[at:m.end]...)
		} else if forms != nil {
			forms = append(append(forms, data[at:m.at]...), m.rep...)
		}
		at, clash = m.end, clash || m.clash
		if fd != nil {
			fd.value, fd.credential = fd.value || !m.shape, fd.credential || m.shape
		}
	}
	if forms != nil {
		forms = append(forms, data[at:]...)
	}
	return append(out, data[at:]...), forms, clash
}

func (sc *Scrubber) scrubAll(data []byte) []byte {
	out, _, _ := sc.marked(data, nil)
	return out
}

// namedEntities: every HTML named reference of at most 8 letters that stands
// for one ASCII character, in lowercase (&lowbar; and &period; are how
// he.encode's encodeEverything writes _ and .), and nbsp as a space.
var namedEntities = map[string]string{
	"tab": "\t", "newline": "\n", "nbsp": " ", "excl": "!", "quot": `"`, "num": "#", "dollar": "$", "percnt": "%", "amp": "&", "apos": "'",
	"lpar": "(", "rpar": ")", "ast": "*", "midast": "*", "plus": "+", "comma": ",", "period": ".", "sol": "/", "colon": ":", "semi": ";",
	"lt": "<", "equals": "=", "gt": ">", "quest": "?", "commat": "@", "lsqb": "[", "lbrack": "[", "bsol": `\`, "rsqb": "]", "rbrack": "]",
	"hat": "^", "lowbar": "_", "underbar": "_", "grave": "`", "lcub": "{", "lbrace": "{", "verbar": "|", "vert": "|", "rcub": "}", "rbrace": "}",
}

// letterNames: the names HTML 4 has for characters past ASCII, in their own letter
// case (&Eacute; is not &eacute;), which is what PHP's htmlentities writes. A
// number (hex) is the code point of the name after it, and each further name is
// one more.
var letterNames = func() map[string]string {
	out, n := map[string]string{}, rune(0)
	for _, w := range strings.Fields(`
		a1 iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg plusmn sup2 sup3 acute
		micro para middot cedil sup1 ordm raquo frac14 frac12 frac34 iquest Agrave Aacute Acirc Atilde Auml Aring
		AElig Ccedil Egrave Eacute Ecirc Euml Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml
		times Oslash Ugrave Uacute Ucirc Uuml Yacute THORN szlig agrave aacute acirc atilde auml aring aelig ccedil
		egrave eacute ecirc euml igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde ouml divide oslash
		ugrave uacute ucirc uuml yacute thorn yuml 152 OElig oelig 160 Scaron scaron 178 Yuml 192 fnof 2c6 circ 2dc
		tilde 391 Alpha Beta Gamma Delta Epsilon Zeta Eta Theta Iota Kappa Lambda Mu Nu Xi Omicron Pi Rho 3a3 Sigma
		Tau Upsilon Phi Chi Psi Omega 3b1 alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi
		omicron pi rho sigmaf sigma tau upsilon phi chi psi omega 3d1 thetasym upsih 3d6 piv 2002 ensp emsp 2009
		thinsp 200c zwnj zwj lrm rlm 2013 ndash mdash 2018 lsquo rsquo sbquo 201c ldquo rdquo bdquo 2020 dagger
		Dagger bull 2026 hellip 2030 permil 2032 prime Prime 2039 lsaquo rsaquo 203e oline 2044 frasl 20ac euro 2111
		image 2118 weierp 211c real 2122 trade 2135 alefsym 2190 larr uarr rarr darr harr 21b5 crarr 21d0 lArr uArr
		rArr dArr hArr 2200 forall 2202 part exist 2205 empty 2207 nabla isin notin 220b ni 220f prod 2211 sum minus
		2217 lowast 221a radic 221d prop infin 2220 ang 2227 and or cap cup int 2234 there4 223c sim 2245 cong 2248
		asymp 2260 ne equiv 2264 le ge 2282 sub sup nsub 2286 sube supe 2295 oplus 2297 otimes 22a5 perp 22c5 sdot
		2308 lceil rceil lfloor rfloor 2329 lang rang 25ca loz 2660 spades 2663 clubs 2665 hearts diams`) {
		if c, err := strconv.ParseUint(w, 16, 32); err == nil {
			n = rune(c)
			continue
		}
		out[w] = string(n)
		n++
	}
	return out
}()

func decodeHTML(b []byte) []byte {
	if bytes.IndexByte(b, '&') < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		i := bytes.IndexByte(b, '&')
		if i < 0 {
			return append(out, b...)
		}
		out = append(out, b[:i]...)
		b = b[i:]
		n, used := decodeEntity(b)
		if used == 0 {
			out = append(out, '&')
			b = b[1:]
			continue
		}
		out = append(out, n...)
		b = b[used:]
	}
	return out
}

// decodeEntity reads one entity at the start of b ('&' first). used is 0
// when there is none.
func decodeEntity(b []byte) (string, int) {
	j := 1
	if j < len(b) && b[j] == '#' {
		j++
		hexMode := false
		if j < len(b) && (b[j] == 'x' || b[j] == 'X') {
			hexMode = true
			j++
		}
		st := j
		for j < len(b) {
			c := b[j]
			if c >= '0' && c <= '9' || hexMode && (c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				j++
				continue
			}
			break
		}
		if j == st {
			return "", 0
		}
		base := 10
		if hexMode {
			base = 16
		}
		digits := strings.TrimLeft(string(b[st:j]), "0") // any number of leading zeros
		if digits == "" {
			digits = "0"
		}
		if len(digits) > 8 {
			return "", 0 // out of range; left as it is
		}
		n, err := strconv.ParseInt(digits, base, 64)
		if err != nil || n < 0 || n > 0x10ffff {
			return "", 0
		}
		if j < len(b) && b[j] == ';' {
			j++
		}
		return string(rune(n)), j
	}
	st := j
	for j < len(b) && j-st < 8 && isAlnum(b[j]) && (j > st || b[j] > '9') {
		j++
	}
	if j < len(b) && b[j] == ';' {
		if r, ok := letterNames[string(b[st:j])]; ok {
			return r, j + 1
		}
		if r, ok := namedEntities[strings.ToLower(string(b[st:j]))]; ok {
			return r, j + 1
		}
	}
	return "", 0
}

func decodeBackslash(b []byte) []byte {
	if bytes.IndexByte(b, '\\') < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\\')
		if i < 0 || i+1 >= len(b) {
			return append(out, b...)
		}
		out = append(out, b[:i]...)
		b = b[i:]
		c := b[1]
		switch c {
		case 'u', 'U':
			if len(b) >= 6 {
				if n, err := strconv.ParseUint(string(b[2:6]), 16, 16); err == nil {
					r := rune(n)
					adv := 6
					if utf16.IsSurrogate(r) && len(b) >= 12 && b[6] == '\\' && b[7]|0x20 == 'u' {
						if n2, err := strconv.ParseUint(string(b[8:12]), 16, 16); err == nil {
							if d := utf16.DecodeRune(r, rune(n2)); d != utf8.RuneError {
								r, adv = d, 12
							}
						}
					}
					out = utf8.AppendRune(out, r)
					b = b[adv:]
					continue
				}
			}
		case 'x', 'X':
			if len(b) >= 4 {
				if n, err := strconv.ParseUint(string(b[2:4]), 16, 8); err == nil {
					out = utf8.AppendRune(out, rune(n))
					b = b[4:]
					continue
				}
			}
		}
		if e, ok := backslashChar[c]; ok {
			c = e
		}
		out = append(out, c)
		b = b[2:]
	}
	return out
}

var backslashChar = map[byte]byte{'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', 'f': '\f', '0': 0}

// decodeRound is one round of the decoded view: NULs dropped, then entities,
// backslash escapes and percent escapes undone.
func decodeRound(b []byte) []byte { return pctDecode(decodeBackslash(decodeHTML(stripNUL(b))), false) }

// fromLeft undoes one round of escapes read from the left, whatever their kinds:
// `\u0025` and then `6e` is `%6e`, where decodeRound goes on and makes an n of it.
func fromLeft(b []byte) []byte {
	b = stripNUL(b)
	out := make([]byte, 0, len(b))
	for p := 0; p < len(b); {
		if m, ok := escapeAt(b, p); ok {
			out, p = append(out, m.is...), m.end
			continue
		}
		out = append(out, b[p])
		p++
	}
	return out
}

func decodedView(b []byte) []byte { return stripNUL(decodeRound(decodeRound(b))) }

// paddedEntity finds a numeric entity padded with 32 or more zeros
// (/&#x?0{32}/i). Spread one character per 60 KB of zeros, a value would fill
// more text than any window holds, so such an entity counts as a leak (7.5).
func paddedEntity(b []byte) bool {
	for {
		i := bytes.Index(b, []byte("&#"))
		if i < 0 {
			return false
		}
		b = b[i+2:]
		if len(b) > 0 && b[0]|0x20 == 'x' {
			b = b[1:]
		}
		z := 0
		for z < len(b) && z < 32 && b[z] == '0' {
			z++
		}
		if z == 32 {
			return true
		}
	}
}

// leaks says whether any value is readable in text or in its decoded view
// (including composed encodings such as JSON-escaped, URL-encoded, or
// MIME-wrapped base64/hex), or the text or its first decoding round holds a
// zero-padded entity.
func (sc *Scrubber) leaks(text []byte) bool {
	if sc.vals.in(text) {
		return true
	}
	if !sc.fold && holdsPrivateKey(text) {
		return true
	}
	if flat := flatView(text); sc.flatHolds(text, flat) || len(flat) < len(text) && !sc.fold && holdsPrivateKey(flat) {
		return true
	}
	if bytes.IndexByte(text, 0) >= 0 || bytes.ContainsAny(text, "&\\%") {
		r1 := decodeRound(text)
		if paddedEntity(stripNUL(text)) || paddedEntity(r1) {
			return true
		}
		dv := stripNUL(decodeRound(r1))
		if !sc.fold && (holdsPrivateKey(dv) || holdsShape(dv)) {
			return true
		}
		flat := flatView(dv)
		if sc.decodedHolds(text, r1, dv, flat) || !sc.fold && len(flat) < len(dv) && holdsPrivateKey(flat) {
			return true
		}
	}
	return false
}

// flatHolds says whether flat, the flat view of b, shows a value or an encoded one.
// Where nothing was left out, the values themselves are looked for in b already.
func (sc *Scrubber) flatHolds(b, flat []byte) bool {
	if len(flat) == len(b) {
		return sc.flatOnly.in(flat)
	}
	return sc.flatVals.in(flat) || sc.encodedVals.in(flat)
}

// decodedHolds says whether a value is readable in text with its escapes undone;
// once is text after one round, dv its decoded view, flat that one's flat view.
func (sc *Scrubber) decodedHolds(text, once, dv, flat []byte) bool {
	if bytes.Equal(text, dv) {
		return false // nothing was undone
	}
	if sc.fold {
		dv, flat = lowerASCII(dv), lowerASCII(flat)
	}
	plainly := func(b []byte) bool { return sc.vals.in(b) || sc.encodedVals.in(b) }
	if plainly(dv) || sc.flatHolds(dv, flat) {
		return true
	}
	if sc.fold {
		text = lowerASCII(text)
	}
	// A value can hold a `%41` itself, which the second round undoes. The text as
	// it is was looked at before this was asked.
	if sc.fold {
		once = decodeRound(text)
	}
	if sc.flatVals.in(flatView(stripNUL(once))) || sc.halfUndone && sc.flatVals.in(flatView(fromLeft(text))) {
		return true
	}
	if first := flatFirst(text); sc.flatVals.in(first) || sc.encodedVals.in(first) {
		return true
	}
	// The decoded view undoes one kind of escape after the other. Read from the
	// left, a text can come out differently: `\u` and then `&#97;`.
	d, letters, ok := sc.inside.in(text, sc.fold)
	if ok || d != nil && !bytes.Equal(d, dv) && (plainly(d) || sc.flatHolds(d, flatView(d))) || sc.spelled.in(text, sc.fold) || sc.spelledFlat.in(text, sc.fold) {
		return true
	}
	if letters == nil {
		return false
	}
	flat = without(letters)
	return plainly(letters) || len(flat) < len(letters) && (sc.encodedVals.in(flat) || !sc.fold && holdsPrivateKey(flat))
}

// readable says whether a value is readable in text or in its decoded view, as
// leaks does. It is asked of text whose shapes are not marked (Scrubber.marked).
func (sc *Scrubber) readable(text []byte) bool {
	if sc.vals.in(text) || sc.flatHolds(text, flatView(text)) {
		return true
	}
	if bytes.IndexByte(text, 0) < 0 && !bytes.ContainsAny(text, `&\%`) {
		return false
	}
	once := decodeRound(text)
	dv := stripNUL(decodeRound(once))
	return sc.decodedHolds(text, once, dv, flatView(dv))
}

// scrubHeader scrubs one header value. ok is false when it must be withheld.
func (sc *Scrubber) scrubHeader(v string) (string, bool) { return sc.scrubHeaderFound(v, nil) }

// scrubHeaderFound is scrubHeader, recording in fd what it met: a header that
// must be withheld counts as a reflected value.
func (sc *Scrubber) scrubHeaderFound(v string, fd *found) (string, bool) {
	out, forms, clash := sc.marked([]byte(v), fd)
	if clash || sc.leaks(out) || forms != nil && sc.readable(forms) {
		if fd != nil {
			fd.value = true
		}
		return "", false
	}
	return string(out), true
}

// receiptWithheld stands in a receipt for a member in which a value was still
// readable (section 9).
const receiptWithheld = "[withheld]"

var crlfSpace = strings.NewReplacer("\r", " ", "\n", " ")

// receiptText is a member of a receipt line that holds text an agent or a grant
// wrote (section 9). A value can be typed into a path, a host, a method or a
// name, in any encoding: it is marked as in a response, and where it would
// still be readable the whole member goes. CR and LF each become a space.
func (sc *Scrubber) receiptText(s string) string {
	out, ok := sc.scrubHeader(s)
	if !ok {
		return receiptWithheld
	}
	return crlfSpace.Replace(out)
}

// nameClean says whether a header name may go out: no form and no value in
// it, in any letter case, plainly or in its decoded view (section 7.5). A name
// cannot carry a mark, so a header whose name fails is dropped whole.
func (sc *Scrubber) nameClean(n string) bool {
	ln := lowerASCII([]byte(n))
	if out := sc.lower.scrubAll(ln); !bytes.Equal(out, ln) {
		return false
	}
	return !sc.lower.leaks(ln)
}

// stream scrubs a body as it arrives (section 7.5).
type stream struct {
	sc      *Scrubber
	pending []byte
	runs    []nulRun // the runs of NUL that pending holds shorter than they are
	window  []byte   // the end of what went out, NUL bytes dropped
	need    int      // decoded characters the window must hold
	held    int      // len(pending) after the last release
	capped  bool     // the last hold would let text go before a value's worth was held back
	found   found    // what the stream met so far
	// more is set while a credential of an open shape is still arriving: its
	// mark went out, and the bytes that go on with it are dropped, until one
	// that does not or a form.
	more func(byte) bool
	// unshaped is the window with its credentials still in it (Scrubber.marked's
	// forms), nil when that is the same text.
	unshaped []byte
}

// nulRun is a run of raw NULs longer than shortRun, held as that many and a
// count of the rest: a file with a gigabyte of zeros in it is held in a few
// bytes for as long as it takes to see what follows. No form holds that many in
// a row and the decoded view drops them all, so the shorter run reads the same.
// The count stands at the middle of its run: a UTF-16 form that starts or ends in
// the run takes one NUL of it, not the count.
type nulRun struct {
	at int
	n  int64
}

const (
	shortRun  = 16
	runMiddle = 8
)

func (sc *Scrubber) newStream() *stream {
	return &stream{sc: sc, need: sc.longestRead + escapeMost}
}

const maxWindow = 1 << 20

var zeros [1 << 16]byte

// take adds what arrived to the pending bytes, its long runs of NUL shortened.
func (st *stream) take(chunk []byte) {
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, 0)
		if i < 0 {
			st.pending = append(st.pending, chunk...)
			return
		}
		st.pending = append(st.pending, chunk[:i]...)
		chunk = chunk[i:]
		n := 1
		for n < len(chunk) && chunk[n] == 0 {
			n++
		}
		chunk = chunk[n:]
		// The run goes on from the end of what is pending.
		had := 0
		for had < shortRun && had < len(st.pending) && st.pending[len(st.pending)-1-had] == 0 {
			had++
		}
		add := min(n, shortRun-had)
		st.pending = append(st.pending, zeros[:add]...)
		if n -= add; n == 0 {
			continue
		}
		at := len(st.pending) - shortRun + runMiddle
		if k := len(st.runs) - 1; k >= 0 && st.runs[k].at == at {
			st.runs[k].n += int64(n)
		} else {
			st.runs = append(st.runs, nulRun{at, int64(n)})
		}
	}
}

// feed takes more input and returns what may be released. cut is true when the
// decoded view found a value: the stream must stop where it stands. It is feedTo
// for a caller that knows the text is short.
func (st *stream) feed(chunk []byte, final bool) (out []byte, cut bool) {
	cut = st.feedTo(chunk, final, func(b []byte) { out = append(out, b...) })
	return out, cut
}

// feedTo is feed that hands what may be released to emit, in pieces: a run of
// NUL can be longer than memory.
func (st *stream) feedTo(chunk []byte, final bool, emit func([]byte)) (cut bool) {
	st.take(chunk)
	// Less than a form's or a shape's length says nothing yet. A long run of NUL
	// at the start waits for nothing.
	if !final && len(st.pending) < st.sc.maxLen && (len(st.runs) == 0 || st.runs[0].at != runMiddle) {
		return false
	}
	// A large held tail (text that decodes to little) is looked at again only
	// once the pending bytes have grown by an eighth: a body that arrives a byte
	// at a time costs a few passes over the tail, not one per byte.
	if !final && st.held >= 4096 && len(st.pending)-st.held < st.held>>3 {
		return false
	}
	// A large window (text that decodes to little, such as a run of %00) is
	// decoded again at every look, so the next look waits until the pending
	// bytes are half its size, as in the reference: more held back, never less.
	// Plain text leaves a window of 4*need, so twice that is a large one.
	if !final && len(st.window) > max(4096, 8*st.need) && len(st.pending) < len(st.window)>>1 {
		return false
	}
	out, longer, cut := st.release(final)
	if cut {
		st.found.withheld = true
		return true
	}
	// Runs are given back their length, in pieces of 64 KB.
	var piece []byte
	at := 0
	for _, r := range longer {
		piece = append(piece, out[at:r.at]...)
		at = r.at
		for n := r.n; n > 0; {
			k := min(n, int64(max(1, len(zeros)-len(piece))))
			piece = append(piece, zeros[:k]...)
			n -= k
			if len(piece) >= len(zeros) {
				emit(piece)
				piece = nil
			}
		}
	}
	if piece = append(piece, out[at:]...); len(piece) > 0 {
		emit(piece)
	}
	return false
}

// release gives what may go out, and where in it a run of NUL is to be made
// longer.
func (st *stream) release(final bool) (out []byte, longer []nulRun, cut bool) {
	p := st.pending
	limit, sure := len(p), len(p)
	if !final {
		limit -= st.hold(p)
		sure = min(sure, max(0, sure-st.sc.longestForm+1))
		// A run of NUL goes out whole or not at all.
		for limit > 0 && limit < len(p) && p[limit] == 0 && p[limit-1] == 0 {
			limit--
		}
	}
	out = make([]byte, 0, limit)
	var forms []byte // out with its credentials still in it, nil while that is the same
	at, run, clash := 0, 0, false
	copyTo := func(to int) {
		for ; run < len(st.runs) && st.runs[run].at < to; run++ {
			if r := st.runs[run]; r.at >= at {
				longer = append(longer, nulRun{len(out) + r.at - at, r.n})
			}
		}
		out = append(out, p[at:to]...)
		if forms != nil {
			forms = append(forms, p[at:to]...)
		}
		at = to
	}
	if st.more != nil {
		for at < sure && st.more(p[at]) && st.sc.formAt(p, at) == nil {
			at++
		}
		forms = append([]byte{}, p[:at]...)
		if final || at < sure {
			st.more = nil
		}
	}
	for {
		m, ok := st.sc.next(p, at, limit, sure)
		if !ok {
			break
		}
		if m.hold {
			limit = m.at
			break
		}
		copyTo(m.at)
		if m.shape && forms == nil {
			forms = append([]byte{}, out...)
		}
		out = append(out, m.rep...)
		if m.shape {
			forms = append(forms, p[m.at:m.end]...)
			st.found.credential = true
			if !final {
				st.more = m.more
			}
		} else {
			if forms != nil {
				forms = append(forms, m.rep...)
			}
			st.found.value = true
		}
		at, clash = m.end, clash || m.clash
	}
	copyTo(max(at, limit))
	st.runs = st.runs[:copy(st.runs, st.runs[run:])]
	for i := range st.runs {
		st.runs[i].at -= at
	}
	st.pending = p[:copy(p, p[at:])]
	st.held = len(st.pending)
	capped := st.capped && !final
	if at == 0 && !capped {
		return nil, nil, false
	}
	// The held-back bytes are read too, marked as they will be: a value that has
	// arrived whole is found before any of it goes out. An escape at their end
	// that may go on is not read yet: `&#x4d` is a character, and with the `;`
	// that follows the end of a form.
	wait := st.pending
	if !final {
		wait = wait[:len(wait)-openEscape(wait)]
	}
	held, heldForms, heldClash := st.sc.marked(wait, nil)
	// Values are looked for in the text before its shapes were marked, too.
	var before []byte
	shaped := st.unshaped != nil || forms != nil || heldForms != nil
	if shaped {
		before = append(append([]byte{}, orElse(st.unshaped, st.window)...), orElse(forms, out)...)
	}
	view := append(st.window, out...)
	all := append(view[:len(view):len(view)], held...)
	// Text that would have to go out before it holds a value's worth of
	// characters is cut, whatever it says: a cut that depends on what it says
	// tells the caller whether a guess at part of a value is right (16.15).
	if clash || heldClash || capped || st.sc.leaks(all) || shaped && st.sc.readable(append(before[:len(before):len(before)], orElse(heldForms, held)...)) {
		return nil, nil, true
	}
	st.window = st.tail(view, st.window)
	st.unshaped = nil
	if shaped {
		if b := st.tail(before, nil); !bytes.Equal(b, st.window) {
			st.unshaped = b
		}
	}
	return out, longer, false
}

func orElse(b, other []byte) []byte {
	if b != nil {
		return b
	}
	return other
}

// hold says how many bytes at the end of p stay back: at least one less than
// the longest form, and enough that their decoded view holds the longest value,
// or its hex or base64, less one character. An encoding the forms do not list but
// the decoded view reads (zero-padded entities, every other character escaped,
// characters spread over runs of NUL) is longer than any form; a tail measured in
// bytes alone would let all but the end of such a value out before the cut.
// Measured in what the decoded view reads, so NULs do not count, and escapeMost
// more, since what is left of an escape the cut went through reads as characters
// too: `mp;` of `&amp;#112;`, or most of a padded entity whose own characters are
// escaped (16.15). When p holds fewer characters than that, the NULs before its
// first character go out and the rest waits, so a body of NULs is not held whole.
// When 1 MiB of p holds fewer, the stream is capped.
func (st *stream) hold(p []byte) int {
	need := st.sc.longestRead - 1 + escapeMost
	reads := func(n int) int { return characters(p[len(p)-n:]) }
	n := st.sc.maxLen - 1
	for n < len(p) && n < maxWindow && reads(n) < need {
		n = min(2*n, len(p))
	}
	n = max(0, min(n, len(p)))
	short, lead := reads(n) < need, nulLead(p)
	st.capped = short && len(p)-n > lead
	if short {
		return min(n, len(p)-lead)
	}
	return n
}

// nulLead is how many bytes at the start of p are NULs as the decoded view
// reads them: raw, or %00, %2500, &#0;, &#x0; (any number of zeros), \u0000
// or \x00. They decode to nothing, so they may go out ahead of a hold.
func nulLead(p []byte) int {
	i := 0
	for i < len(p) {
		t := p[i:]
		switch {
		case t[0] == 0:
			i++
		case bytes.HasPrefix(t, []byte("%00")):
			i += 3
		case bytes.HasPrefix(t, []byte("%2500")):
			i += 5
		case bytes.HasPrefix(t, []byte(`\u0000`)):
			i += 6
		case bytes.HasPrefix(t, []byte(`\x00`)):
			i += 4
		case bytes.HasPrefix(t, []byte("&#")):
			j := 2
			if j < len(t) && t[j]|0x20 == 'x' {
				j++
			}
			k := j
			for k < len(t) && t[k] == '0' {
				k++
			}
			if k == j || k >= len(t) || t[k] != ';' {
				return i
			}
			i += k + 1
		default:
			return i
		}
	}
	return i
}

// tail keeps the end of what went out: enough that its decoded view holds at
// least twice the longest value and an escape more, up to 1 MiB. NUL bytes are
// dropped first; the decoded view drops them before anything else, so the
// window means the same without them, and a run of NULs keeps it small. It goes
// in buf when it fits.
func (st *stream) tail(view, buf []byte) []byte {
	v := view[:0]
	for len(view) > 0 { // drop NULs in place
		i := bytes.IndexByte(view, 0)
		if i < 0 {
			v = append(v, view...)
			break
		}
		v = append(v, view[:i]...)
		view = view[i+1:]
	}
	enough := func(t []byte) bool { return characters(t) >= st.need }
	w := len(v)
	if w > 4*st.need {
		if !enough(v[max(0, len(v)-maxWindow):]) {
			w = maxWindow // even the most it may keep is not enough: keep the most
		} else {
			for w = 4 * st.need; w < len(v) && !enough(v[len(v)-w:]); w *= 2 {
			}
		}
	}
	w = min(w, len(v), maxWindow)
	keep := v[len(v)-w:]
	if cap(buf) >= w {
		return append(buf[:0], keep...) // copy is a memmove: overlap is fine
	}
	return append(make([]byte, 0, 2*w+40<<10), keep...) // room for the next 32 KiB read
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'f' }
