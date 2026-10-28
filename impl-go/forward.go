package main

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

var hopHeaders = map[string]bool{"connection": true, "keep-alive": true, "proxy-connection": true, "te": true,
	"trailer": true, "transfer-encoding": true, "upgrade": true, "host": true, "content-length": true,
	"accept-encoding": true, "accept-charset": true, "expect": true, "dpop": true}

// upstreamDown answers 502 `upstream`. The receipt already says the request
// was sent.
func upstreamDown(bw *bufio.Writer, req *Request) {
	writeRefusal(bw, req, refuse("upstream", "the upstream could not be reached or did not answer"))
}

// forward runs step 11 and the response duties (section 7.5).
func (sp *SwapPoint) forward(d *dec, bw *bufio.Writer) bool {
	req := d.req
	rest := d.rest
	connListed := map[string]bool{}
	if v, n := req.get("Connection"); n > 0 {
		for _, t := range strings.Split(v, ",") {
			connListed[strings.ToLower(strings.TrimSpace(t))] = true
		}
	}
	var out []Header
	placed := false
	for _, h := range req.Headers {
		ln := strings.ToLower(h.Name)
		if hopHeaders[ln] || connListed[ln] || strings.HasPrefix(ln, "sti-") || d.key != nil && (ln == "range" || ln == "if-range") {
			continue
		}
		if d.key != nil && !d.key.Site.isQuery() && strings.EqualFold(h.Name, d.key.Site.Header) {
			if !placed {
				out = append(out, Header{d.key.Site.Header, strings.Replace(d.key.Site.Template, "{secret}", string(d.key.value), 1)})
				placed = true
			}
			continue
		}
		out = append(out, h)
	}
	if d.key != nil && d.key.Site.isQuery() {
		rest = rest[:d.qStart] + d.key.Site.Query + "=" + encodeURIComponent(d.key.value) + rest[d.qEnd:]
	}

	raw, err := net.DialTimeout("tcp", sp.cfg.Upstream, upstreamDial)
	if err != nil {
		upstreamDown(bw, req)
		return true
	}
	defer raw.Close()
	uc := &dlConn{Conn: raw, rd: upstreamHead, wd: upstreamWrite}
	ubw := bufio.NewWriterSize(uc, 16384)
	fmt.Fprintf(ubw, "%s /%s%s HTTP/1.1\r\nHost: %s\r\n", req.Method, d.host, rest, d.host)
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
	encoding := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	withhold := false
	switch encoding {
	case "", "identity":
	case "gzip", "x-gzip":
		if gr, err := gzip.NewReader(resp.Body); err == nil {
			body = gr
		} else {
			withhold = true
		}
	case "deflate":
		br := bufio.NewReader(resp.Body)
		if zr, err := zlib.NewReader(br); err == nil {
			body = zr
		} else {
			body = flate.NewReader(br)
		}
	default:
		withhold = true
	}

	names := make([]string, 0, len(resp.Header))
	for n := range resp.Header {
		names = append(names, n)
	}
	sort.Strings(names)
	var hdrs []Header
	for _, n := range names {
		ln := strings.ToLower(n)
		if hopHeaders[ln] && ln != "dpop" || ln == "content-encoding" || !sp.scrub.nameClean(n) {
			continue
		}
		for _, v := range resp.Header[n] {
			if sv, ok := sp.scrub.scrubHeader(v); ok {
				hdrs = append(hdrs, Header{n, sv})
			}
		}
	}
	if (resp.StatusCode == 401 || resp.StatusCode == 403) && d.key != nil {
		hdrs = append(hdrs, Header{"STI-Notice", "key-rejected " + d.key.Name})
	}
	noBody := req.Method == "HEAD" || resp.StatusCode == 204 || resp.StatusCode == 304 || resp.StatusCode < 200
	if noBody {
		writeHead(bw, resp.StatusCode, hdrs)
		bw.Flush()
		return true
	}
	if withhold {
		hdrs = append(hdrs, Header{"STI-Notice", "body-withheld"}, Header{"Content-Length", "0"})
		writeHead(bw, resp.StatusCode, hdrs)
		bw.Flush()
		return true
	}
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
	st := sp.scrub.newStream()
	buf := make([]byte, 32768)
	for {
		n, rerr := body.Read(buf)
		final := rerr != nil
		// A body that ends early (a reset, a short Content-Length or chunk
		// stream, a cut gzip) must not look complete: what is safe goes out,
		// then the stream stops without its last chunk.
		truncated := rerr != nil && rerr != io.EOF
		chunk, cut := st.feed(buf[:n], final)
		if cut {
			if !sent {
				hdrs = append(hdrs, Header{"STI-Notice", "body-withheld"}, Header{"Content-Length", "0"})
				writeHead(bw, resp.StatusCode, hdrs)
				bw.Flush()
				return true
			}
			bw.Flush()
			return false // cut where it stands: no last chunk
		}
		if len(chunk) > 0 {
			if !sent {
				sendHead()
			}
			writeChunk(chunk)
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
