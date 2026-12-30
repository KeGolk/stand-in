package swappoint

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Section 8: whether the client still waits, asked while its card was open. A
// client that waits may have sent its next request already, and that one must
// not be lost; one that closed its side is gone even with the socket open.
func TestHungUp(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pair := func() (client *net.TCPConn, server net.Conn) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.TCPConn), s
	}
	c, s := pair()
	defer c.Close()
	defer s.Close()
	br := bufio.NewReader(s)
	if hungUp(s, br) {
		t.Fatal("a client that waits counts as gone")
	}
	io.WriteString(c, "GET /next")
	time.Sleep(20 * time.Millisecond)
	if hungUp(s, br) {
		t.Fatal("a client that sent its next request counts as gone")
	}
	got := make([]byte, 9)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "GET /next" {
		t.Fatalf("the next request was lost: %q %v", got, err)
	}
	io.WriteString(c, "GET /next")
	c.CloseWrite()
	time.Sleep(20 * time.Millisecond)
	if !hungUp(s, br) {
		t.Fatal("a client that sent its next request and closed its side does not count as gone")
	}
	c2, s2 := pair()
	defer c2.Close()
	defer s2.Close()
	io.WriteString(c2, strings.Repeat("x", 100))
	if br := bufio.NewReaderSize(s2, 64); !hungUp(s2, br) {
		t.Fatal("a client that sent more than is read ahead counts as waiting, though it may have left")
	}
}
