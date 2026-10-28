package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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
	close   bool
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

const maxBody = 32 << 20

var errBad = errors.New("bad request")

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
	r := &Request{Method: parts[0], Target: parts[1], Proto: parts[2]}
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
		return r, sendContinue, nil // body read by caller
	case ncl > 0:
		for _, h := range r.Headers {
			if strings.EqualFold(h.Name, "Content-Length") && h.Value != cl {
				return nil, false, errBad
			}
		}
		if cl == "" || strings.Trim(cl, "0123456789") != "" || len(cl) > 10 {
			return nil, false, errBad
		}
		n, _ := strconv.Atoi(cl)
		if n > maxBody {
			return nil, false, errBad
		}
		r.Body = make([]byte, n)
		return r, sendContinue, nil
	}
	return r, false, nil
}

func readChunked(br *bufio.Reader) ([]byte, error) {
	var body []byte
	for {
		l, err := readLine(br, 4096)
		if err != nil {
			return nil, err
		}
		if i := strings.IndexByte(l, ';'); i >= 0 {
			l = l[:i]
		}
		n, err := strconv.ParseInt(strings.TrimSpace(l), 16, 64)
		if err != nil || n < 0 || int64(len(body))+n > maxBody {
			return nil, errBad
		}
		if n == 0 {
			for {
				t, err := readLine(br, 65536)
				if err != nil {
					return nil, err
				}
				if t == "" {
					return body, nil
				}
			}
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return nil, err
		}
		body = append(body, buf...)
		if l, err := readLine(br, 2); err != nil || l != "" {
			return nil, errBad
		}
	}
}

// Response writing.
type respWriter struct {
	bw      *bufio.Writer
	conn    net.Conn
	req     *Request
	chunked bool
	noBody  bool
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

func (sp *SwapPoint) serveConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReaderSize(c, 65536)
	bw := bufio.NewWriterSize(c, 65536)
	for {
		c.SetReadDeadline(time.Now().Add(120 * time.Second))
		req, cont, err := readRequest(br)
		if err != nil {
			if err == errBad {
				writeFull(bw, &Request{close: true}, 400, []Header{{"Content-Type", "text/plain"}}, []byte("bad request\n"))
			}
			return
		}
		if cont {
			bw.WriteString("HTTP/1.1 100 Continue\r\n\r\n")
			bw.Flush()
		}
		if te, n := req.get("Transfer-Encoding"); n > 0 && te != "" {
			b, err := readChunked(br)
			if err != nil {
				writeFull(bw, &Request{close: true}, 400, nil, nil)
				return
			}
			req.Body = b
		} else if req.Body != nil {
			if _, err := io.ReadFull(br, req.Body); err != nil {
				return
			}
		}
		req.Peer = c.RemoteAddr()
		c.SetReadDeadline(time.Time{})
		keep := sp.handle(req, bw, c)
		bw.Flush()
		if !keep || req.close {
			return
		}
	}
}

func isLoopback(a net.Addr) bool {
	ta, ok := a.(*net.TCPAddr)
	return ok && ta.IP.IsLoopback()
}

func jsonResp(bw *bufio.Writer, req *Request, status int, body []byte) {
	writeFull(bw, req, status, []Header{{"Content-Type", "application/json"}, {"Cache-Control", "no-store"}}, body)
}

var _ = bytes.NewReader
