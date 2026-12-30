package swappoint

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type Header struct{ Name, Value string }

type Request struct {
	Method  string
	Target  string
	Proto   string
	Headers []Header
	Body    []byte
	Peer    net.Addr
	Local   net.Addr // the address the connection came in on
	close   bool
	length  int64 // Content-Length, -1 when there is none
	chunked bool
	gone    func() bool // whether the client stopped waiting for the answer (section 8); nil: not known
}

func (r *Request) get(name string) (string, int) {
	v, n := "", 0
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			if n == 0 {
				v = h.Value
			}
			n++
		}
	}
	return v, n
}

// Listener and upstream time limits. A client gets idleTimeout between
// requests, headerTimeout for a request's head and bodyIdle between body reads
// (bodyTotal for the whole body); every write to it may take writeTimeout.
const (
	idleTimeout   = 120 * time.Second
	headerTimeout = 15 * time.Second
	bodyIdle      = 30 * time.Second
	bodyTotal     = 10 * time.Minute
	writeTimeout  = 60 * time.Second

	upstreamDial  = 10 * time.Second
	upstreamWrite = 60 * time.Second
	upstreamHead  = 300 * time.Second // a slow API may think for minutes before its head
	upstreamIdle  = 120 * time.Second // between body reads
)

var (
	errBad      = errors.New("bad request")
	errTooLarge = errors.New("body over max_body")
)

// dlConn renews a deadline before every read (rd) and write (wd), so a peer
// that stops reading or sending is dropped instead of pinning a goroutine.
type dlConn struct {
	net.Conn
	rd, wd time.Duration
}

func (c *dlConn) Read(p []byte) (int, error) {
	if c.rd > 0 {
		c.SetReadDeadline(time.Now().Add(c.rd))
	}
	return c.Conn.Read(p)
}

func (c *dlConn) Write(p []byte) (int, error) {
	if c.wd > 0 {
		c.SetWriteDeadline(time.Now().Add(c.wd))
	}
	return c.Conn.Write(p)
}

func readLine(br *bufio.Reader, limit int) (string, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err != nil {
			return "", err
		}
		buf = append(buf, chunk...)
		if len(buf) > limit {
			return "", errBad
		}
		if !isPrefix {
			return string(buf), nil
		}
	}
}

// readRequest reads a request head. The body is left for readBody.
func readRequest(br *bufio.Reader) (*Request, bool, error) {
	line, err := readLine(br, 65536)
	if err != nil {
		return nil, false, err
	}
	for line == "" { // tolerate stray CRLF between requests
		if line, err = readLine(br, 65536); err != nil {
			return nil, false, err
		}
	}
	parts := strings.Split(line, " ")
	if len(parts) != 3 || !isToken(parts[0]) || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return nil, false, errBad
	}
	// Methods are case-sensitive (RFC 9110 9.1): "get" is not GET, and an
	// upstream may read it either way. Only uppercase letters are taken.
	if strings.Trim(parts[0], "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return nil, false, errBad
	}
	r := &Request{Method: parts[0], Target: parts[1], Proto: parts[2], length: -1}
	total := 0
	for {
		l, err := readLine(br, 65536)
		if err != nil {
			return nil, false, errBad
		}
		if l == "" {
			break
		}
		total += len(l)
		if total > 131072 || len(r.Headers) > 256 {
			return nil, false, errBad
		}
		if l[0] == ' ' || l[0] == '\t' {
			return nil, false, errBad
		}
		i := strings.IndexByte(l, ':')
		if i <= 0 || !isToken(l[:i]) {
			return nil, false, errBad
		}
		v := strings.Trim(l[i+1:], " \t")
		for k := 0; k < len(v); k++ {
			if v[k] < 0x20 && v[k] != '\t' || v[k] == 0x7f {
				return nil, false, errBad
			}
		}
		r.Headers = append(r.Headers, Header{l[:i], v})
	}
	// RFC 9112 3.2: an HTTP/1.1 request without exactly one Host is refused.
	if _, nh := r.get("Host"); r.Proto == "HTTP/1.1" && nh != 1 {
		return nil, false, errBad
	}
	te, nte := r.get("Transfer-Encoding")
	cl, ncl := r.get("Content-Length")
	if conn, _ := r.get("Connection"); strings.Contains(strings.ToLower(conn), "close") || r.Proto == "HTTP/1.0" {
		r.close = true
	}
	expect, _ := r.get("Expect")
	sendContinue := strings.EqualFold(expect, "100-continue")
	switch {
	case nte > 0 && ncl > 0:
		return nil, false, errBad
	case nte > 0:
		if nte != 1 || !strings.EqualFold(strings.TrimSpace(te), "chunked") {
			return nil, false, errBad
		}
		r.chunked = true
		return r, sendContinue, nil
	case ncl > 0:
		for _, h := range r.Headers {
			if strings.EqualFold(h.Name, "Content-Length") && h.Value != cl {
				return nil, false, errBad
			}
		}
		if cl == "" || strings.Trim(cl, "0123456789") != "" || len(cl) > 18 {
			return nil, false, errBad
		}
		r.length, _ = strconv.ParseInt(cl, 10, 64)
		return r, sendContinue && r.length > 0, nil
	}
	return r, false, nil
}

// readBody reads a request body, growing the buffer as bytes arrive and never
// past max. errTooLarge means the body is longer than max.
func readBody(br *bufio.Reader, req *Request, max int64, start time.Time) ([]byte, error) {
	if req.length > max {
		return nil, errTooLarge
	}
	var buf bytes.Buffer
	copyN := func(n int64) error {
		for n > 0 {
			if time.Since(start) > bodyTotal {
				return errBad
			}
			step := n
			if step > 1<<20 {
				step = 1 << 20
			}
			k, err := io.CopyN(&buf, br, step)
			n -= k
			if err != nil {
				return err
			}
		}
		return nil
	}
	if req.length >= 0 {
		if req.length == 0 {
			return nil, nil
		}
		if err := copyN(req.length); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	if !req.chunked {
		return nil, nil
	}
	for {
		l, err := readLine(br, 4096)
		if err != nil {
			return nil, err
		}
		if i := strings.IndexByte(l, ';'); i >= 0 {
			l = l[:i]
		}
		l = strings.TrimRight(l, " \t")
		if l == "" || len(l) > 15 || strings.Trim(l, "0123456789abcdefABCDEF") != "" {
			return nil, errBad
		}
		n, _ := strconv.ParseInt(l, 16, 64)
		if int64(buf.Len())+n > max {
			return nil, errTooLarge
		}
		if n == 0 {
			for {
				t, err := readLine(br, 65536)
				if err != nil {
					return nil, err
				}
				if t == "" {
					return buf.Bytes(), nil
				}
			}
		}
		if err := copyN(n); err != nil {
			return nil, err
		}
		if l, err := readLine(br, 2); err != nil || l != "" {
			return nil, errBad
		}
	}
}

func writeHead(bw *bufio.Writer, status int, hdrs []Header) {
	text := http.StatusText(status)
	if text == "" {
		text = "Status"
	}
	fmt.Fprintf(bw, "HTTP/1.1 %d %s\r\n", status, text)
	for _, h := range hdrs {
		bw.WriteString(h.Name)
		bw.WriteString(": ")
		bw.WriteString(h.Value)
		bw.WriteString("\r\n")
	}
	bw.WriteString("\r\n")
}

// writeFull writes a whole response with a known body.
func writeFull(bw *bufio.Writer, req *Request, status int, hdrs []Header, body []byte) {
	hdrs = append(hdrs, Header{"Content-Length", strconv.Itoa(len(body))})
	if req != nil && req.close {
		hdrs = append(hdrs, Header{"Connection", "close"})
	}
	writeHead(bw, status, hdrs)
	if req == nil || req.Method != "HEAD" {
		bw.Write(body)
	}
	bw.Flush()
}

func (sp *SwapPoint) serveConn(raw net.Conn) {
	defer raw.Close()
	c := &dlConn{Conn: raw, wd: writeTimeout}
	br := bufio.NewReaderSize(c, 65536)
	bw := bufio.NewWriterSize(c, 65536)
	if !isLoopback(raw.RemoteAddr()) && !sp.cfg.Relay {
		writeFull(bw, &Request{close: true}, 403, []Header{{"Content-Type", "text/plain"}}, []byte("loopback peers only\n"))
		return
	}
	for {
		raw.SetReadDeadline(time.Now().Add(idleTimeout))
		if _, err := br.Peek(1); err != nil {
			return
		}
		raw.SetReadDeadline(time.Now().Add(headerTimeout))
		req, cont, err := readRequest(br)
		if err != nil {
			if err == errBad {
				writeFull(bw, &Request{close: true}, 400, []Header{{"Content-Type", "text/plain"}}, []byte("bad request\n"))
			}
			return
		}
		req.Peer, req.Local = raw.RemoteAddr(), raw.LocalAddr()
		if req.length > sp.cfg.MaxBody {
			sp.tooLarge(bw, raw, req)
			return
		}
		if cont {
			bw.WriteString("HTTP/1.1 100 Continue\r\n\r\n")
			bw.Flush()
		}
		raw.SetReadDeadline(time.Time{})
		c.rd = bodyIdle
		body, err := readBody(br, req, sp.cfg.MaxBody, time.Now())
		c.rd = 0
		if err == errTooLarge {
			sp.tooLarge(bw, raw, req)
			return
		}
		if err != nil {
			if err == errBad {
				writeFull(bw, &Request{close: true}, 400, nil, nil)
			}
			return
		}
		req.Body = body
		raw.SetReadDeadline(time.Time{})
		req.gone = func() bool { return hungUp(raw, br) }
		keep := sp.handle(req, bw)
		bw.Flush()
		if !keep || req.close {
			return
		}
	}
}

// hungUp says whether the client closed its side of the connection. It reads
// ahead for a moment, past what the client sent already: one that waits sends
// nothing, or its next requests, which stay in br. If those fill br, the end
// of the connection may lie behind them: it counts as closed.
func hungUp(raw net.Conn, br *bufio.Reader) bool {
	raw.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	defer raw.SetReadDeadline(time.Time{})
	for {
		if _, err := br.Peek(br.Buffered() + 1); err != nil {
			return !errors.Is(err, os.ErrDeadlineExceeded)
		}
	}
}

// tooLarge answers 413 before any decision. The body is not kept; what the
// client still sends is read and dropped for a moment, so it gets the answer
// rather than a reset, and then the connection closes.
func (sp *SwapPoint) tooLarge(bw *bufio.Writer, conn net.Conn, req *Request) {
	req.close = true
	writeRefusal(bw, req, refuse("too-large", "the body is longer than max_body ("+strconv.FormatInt(sp.cfg.MaxBody, 10)+" bytes)"))
	bw.Flush()
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	io.CopyN(io.Discard, conn, 128<<20)
}

// notOwn is what a local swap point answers to a request forItself refuses.
const notOwn = "this swap point answers programs on this machine at 127.0.0.1, localhost or [::1] with its own port, and no web page (local_names adds a name)\n"

// forItself says whether a request to a local swap point is for its own
// address and was not sent by another web page (section 7.1). A browser is a
// loopback peer too, and it sends what any page asks it to. A page can point a
// name of its own at 127.0.0.1 (DNS rebinding), but then Host is that name; and
// a browser says which page asked: in Origin, or when it leaves that out, in
// Sec-Fetch-Site. Programs send neither.
func (sp *SwapPoint) forItself(req *Request) bool {
	la, ok := req.Local.(*net.TCPAddr)
	if !ok {
		return false
	}
	port := strconv.Itoa(la.Port)
	own := func(h string) bool {
		h = strings.ToLower(h)
		is := func(a string) bool {
			short, web := strings.CutSuffix(a, ":80")
			return h == a || web && h == short
		}
		for _, n := range [...]string{"127.0.0.1", "localhost", "[::1]"} {
			if is(n + ":" + port) {
				return true
			}
		}
		for _, n := range sp.cfg.LocalNames {
			if !strings.Contains(n, ":") {
				n += ":" + port
			}
			if is(n) {
				return true
			}
		}
		return la.IP.IsLoopback() && is(net.JoinHostPort(la.IP.String(), port))
	}
	host, n := req.get("Host")
	if n != 1 || !own(host) {
		return false
	}
	origins, sameSite := 0, true
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "Origin") {
			origins++
			o := strings.ToLower(h.Value)
			if !strings.HasPrefix(o, "http://") || !own(o[len("http://"):]) {
				return false
			}
		}
		if strings.EqualFold(h.Name, "Sec-Fetch-Site") && !strings.EqualFold(h.Value, "same-origin") && !strings.EqualFold(h.Value, "none") {
			sameSite = false
		}
	}
	return origins > 0 || sameSite
}

func isLoopback(a net.Addr) bool {
	ta, ok := a.(*net.TCPAddr)
	return ok && ta.IP.IsLoopback()
}

func jsonResp(bw *bufio.Writer, req *Request, status int, body []byte) {
	writeFull(bw, req, status, []Header{{"Content-Type", "application/json"}, {"Cache-Control", "no-store"}}, body)
}
