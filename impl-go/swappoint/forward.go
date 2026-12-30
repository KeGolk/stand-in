package swappoint

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// rewindReader records bytes read while probing for a zlib header so a failed
// zlib.NewReader falls back to raw RFC 1951 deflate without losing those bytes.
type rewindReader struct {
	r         io.Reader
	recording bool
	buf       []byte
}

func (rr *rewindReader) Read(p []byte) (int, error) {
	n, err := rr.r.Read(p)
	if rr.recording && n > 0 {
		rr.buf = append(rr.buf, p[:n]...)
	}
	return n, err
}

var hopHeaders = map[string]bool{"connection": true, "keep-alive": true, "proxy-connection": true, "te": true,
	"trailer": true, "transfer-encoding": true, "upgrade": true, "host": true, "content-length": true,
	"accept-encoding": true, "accept-charset": true, "expect": true, "dpop": true, "proxy-authorization": true}

// credentialHeader says whether a response header hands the agent a credential
// of its own (section 7.5): a session cookie, or a token header such as
// OpenStack's X-Subject-Token. ln is lowercase.
func credentialHeader(ln string) bool {
	switch ln {
	case "set-cookie", "set-cookie2", "authorization", "authentication-info":
		return true
	}
	for _, w := range []string{"token", "secret", "session", "passw", "apikey", "api-key", "api_key"} {
		if strings.Contains(ln, w) {
			return true
		}
	}
	return false
}

// upstreamDown answers 502 `upstream`. The receipt already says the request
// was sent.
func upstreamDown(bw *bufio.Writer, req *Request) {
	writeRefusal(bw, req, refuse("upstream", "the upstream could not be reached or did not answer"))
}

// forward runs step 11 and the response duties (section 7.5).
func (sp *SwapPoint) forward(d *dec, bw *bufio.Writer) bool {
	req := d.req
	rest := d.rest
	// A minted site's token is minted now, after the forward receipt, unless
	// one is still good for a minute (section 5.2). Without one nothing goes
	// out.
	secretText := ""
	if d.key != nil && d.key.Site.Mint != nil {
		tok, err := sp.mintedToken(d.key, d.rn)
		if err != nil {
			sp.debugf("mint %s: %s", d.key.Name, err.Error())
			writeRefusal(bw, req, refuse("upstream", "the token endpoint gave no token for this key; nothing went to the upstream"))
			return true
		}
		secretText = tok
	} else if d.key != nil {
		secretText = string(d.key.value)
	}
	var out []Header
	placed := false
	for _, h := range req.Headers {
		ln := strings.ToLower(h.Name)
		if hopHeaders[ln] || strings.HasPrefix(ln, "sti-") || d.key != nil && (ln == "range" || ln == "if-range") {
			continue
		}
		if d.key != nil && d.key.Site.Basic != nil && strings.EqualFold(h.Name, "Authorization") {
			if !placed {
				out = append(out, Header{"Authorization", basicOf(d.key.Site.Basic.Username, secretText)})
				placed = true
			}
			continue
		}
		if d.key != nil && d.key.Site.SigV4 == nil && !d.key.Site.isQuery() && strings.EqualFold(h.Name, d.key.Site.Header) {
			if !placed {
				out = append(out, Header{d.key.Site.Header, strings.Replace(d.key.Site.Template, "{secret}", secretText, 1)})
				placed = true
			}
			continue
		}
		out = append(out, h)
	}
	if d.key != nil && d.key.Site.SigV4 != nil {
		out = sigV4Headers(out, d, d.host)
	}
	if d.key != nil && d.key.Site.isQuery() {
		rest = rest[:d.qStart] + d.key.Site.Query + "=" + encodeURIComponent(d.key.value) + rest[d.qEnd:]
	}

	raw, before, err := sp.dialOrigin(d.host)
	if err != nil {
		sp.debugf("egress %s: %s", d.host, err.Error())
		upstreamDown(bw, req)
		return true
	}
	defer raw.Close()
	uc := &dlConn{Conn: raw, rd: upstreamHead, wd: upstreamWrite}
	ubw := bufio.NewWriterSize(uc, 16384)
	fmt.Fprintf(ubw, "%s %s%s HTTP/1.1\r\nHost: %s\r\n", req.Method, before, rest, d.host)
	for _, h := range out {
		ubw.WriteString(h.Name + ": " + h.Value + "\r\n")
	}
	_, hadCL := req.get("Content-Length")
	_, hadTE := req.get("Transfer-Encoding")
	if len(req.Body) > 0 || hadCL > 0 || hadTE > 0 {
		ubw.WriteString("Content-Length: " + strconv.Itoa(len(req.Body)) + "\r\n")
	}
	ubw.WriteString("Accept-Encoding: identity\r\nConnection: close\r\n\r\n")
	ubw.Write(req.Body)
	rest = ""
	if err := ubw.Flush(); err != nil {
		upstreamDown(bw, req)
		return true
	}
	ubr := bufio.NewReaderSize(uc, 32768)
	resp, err := http.ReadResponse(ubr, &http.Request{Method: req.Method})
	// Interim answers (100, 103) are not passed on; the final one follows.
	for err == nil && resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != 101 {
		resp.Body.Close()
		resp, err = http.ReadResponse(ubr, &http.Request{Method: req.Method})
	}
	if err != nil {
		upstreamDown(bw, req)
		return true
	}
	defer resp.Body.Close()
	uc.rd = upstreamIdle

	var body io.Reader = resp.Body
	// Every Content-Encoding header, as one list: a second one read alone
	// would let a coding through undecoded (7.5).
	encoding := fieldText(strings.Join(resp.Header.Values("Content-Encoding"), ", "))
	withhold := false
	switch encoding {
	case "", "identity":
	case "gzip", "x-gzip":
		if gr, err := gzip.NewReader(resp.Body); err == nil {
			defer gr.Close()
			body = gr
		} else {
			withhold = true
		}
	case "deflate":
		br := bufio.NewReader(resp.Body)
		rr := &rewindReader{r: br, recording: true}
		if zr, err := zlib.NewReader(rr); err == nil {
			rr.recording = false
			rr.buf = nil
			defer zr.Close()
			body = zr
		} else {
			fr := flate.NewReader(io.MultiReader(bytes.NewReader(rr.buf), br))
			defer fr.Close()
			body = fr
		}
	default:
		withhold = true
	}

	names := make([]string, 0, len(resp.Header))
	for n := range resp.Header {
		names = append(names, n)
	}
	sort.Strings(names)
	// What the scrub met goes on record after the response (section 9), on
	// every way out of here.
	var fd found
	// One scrubber for the whole response: a mint elsewhere may swap in a
	// new one.
	sc := sp.scrub.Load()
	st := sc.newStream()
	// A key's withheld fields are cut after the scrub, from what it releases.
	var fc *fieldCut
	if d.key != nil {
		fc = newFieldCut(d.key.Fields)
	}
	defer func() {
		if fc != nil && fc.found {
			fd.credential = true
		}
		st.found.value = st.found.value || fd.value
		st.found.credential = st.found.credential || fd.credential
		st.found.withheld = st.found.withheld || fd.withheld
		sp.writeNotice(d, st.found)
	}()
	var hdrs []Header
	for _, n := range names {
		ln := strings.ToLower(n)
		if hopHeaders[ln] && ln != "dpop" || ln == "content-encoding" || strings.HasPrefix(ln, "sti-") {
			continue
		}
		if !sc.nameClean(n) {
			fd.value = true
			continue
		}
		// A session cookie or a token header is a credential of the agent's
		// own (section 7.5): dropped whole.
		if credentialHeader(ln) {
			fd.credential = true
			continue
		}
		for _, v := range resp.Header[n] {
			if sv, ok := sc.scrubHeaderFound(v, &fd); ok {
				hdrs = append(hdrs, Header{n, sv})
			}
		}
	}
	var notices []string
	if (resp.StatusCode == 401 || resp.StatusCode == 403) && d.key != nil {
		notices = append(notices, "key-rejected "+d.key.Name)
	}
	if fd.credential {
		notices = append(notices, "credential-withheld")
	}
	// One STI-Notice, its notices in this order, with body-withheld last when
	// the body is withheld.
	notice := func(more ...string) []Header {
		all := append(notices[:len(notices):len(notices)], more...)
		if len(all) == 0 {
			return hdrs
		}
		return append(hdrs[:len(hdrs):len(hdrs)], Header{"STI-Notice", strings.Join(all, ", ")})
	}
	noBody := req.Method == "HEAD" || resp.StatusCode == 204 || resp.StatusCode == 304 || resp.StatusCode < 200
	if noBody {
		writeHead(bw, resp.StatusCode, notice())
		bw.Flush()
		return true
	}
	if withhold {
		fd.withheld = true
		writeHead(bw, resp.StatusCode, append(notice("body-withheld"), Header{"Content-Length", "0"}))
		bw.Flush()
		return true
	}
	hdrs = notice()
	http10 := req.Proto == "HTTP/1.0"
	sent := false
	sendHead := func() {
		h := hdrs
		if http10 {
			h = append(h, Header{"Connection", "close"})
		} else {
			h = append(h, Header{"Transfer-Encoding", "chunked"})
		}
		writeHead(bw, resp.StatusCode, h)
		sent = true
	}
	writeChunk := func(b []byte) {
		if http10 {
			bw.Write(b)
		} else {
			fmt.Fprintf(bw, "%x\r\n", len(b))
			bw.Write(b)
			bw.WriteString("\r\n")
		}
		bw.Flush()
	}
	buf := make([]byte, 32768)
	for {
		n, rerr := body.Read(buf)
		final := rerr != nil
		// A body that ends early (a reset, a short Content-Length or chunk
		// stream, a cut gzip) must not look complete: what is safe goes out,
		// then the stream stops without its last chunk.
		truncated := rerr != nil && rerr != io.EOF
		send := func(b []byte) {
			if len(b) == 0 {
				return
			}
			if !sent {
				sendHead()
			}
			writeChunk(b)
		}
		cut := st.feedTo(buf[:n], final, func(b []byte) {
			if fc != nil {
				b = fc.push(b)
			}
			send(b)
		})
		if cut {
			if !sent {
				hdrs = append(notice("body-withheld"), Header{"Content-Length", "0"})
				writeHead(bw, resp.StatusCode, hdrs)
				bw.Flush()
				return true
			}
			bw.Flush()
			return false // cut where it stands: no last chunk
		}
		if final && fc != nil {
			send(fc.end())
		}
		if truncated {
			if !sent {
				sendHead()
			}
			bw.Flush()
			return false
		}
		if final {
			break
		}
	}
	if !sent {
		sendHead()
	}
	if !http10 {
		bw.WriteString("0\r\n\r\n")
	}
	bw.Flush()
	return !http10
}
