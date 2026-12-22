package swappoint

import (
	"context"
	"encoding/base64"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV110ComposedBase64Scrub(t *testing.T) {
	// Value chosen so its base64 contains '/', '+', and '='.
	val := "hp_test_secret_??>>__99887766_end!"
	b64 := base64.StdEncoding.EncodeToString([]byte(val))
	if !strings.Contains(b64, "/") || !strings.Contains(b64, "+") {
		// Ensure both '/' and '+' appear in standard base64.
		val = "hp_test_secret_\xfb\xff\xfe_99887766!"
		b64 = base64.StdEncoding.EncodeToString([]byte(val))
	}
	sc := newScrubber([]*Key{{Name: "API_KEY", value: secret(val)}})

	cases := []struct {
		name string
		body string
	}{
		{"json_escaped_b64_slash", `{"d":"` + strings.ReplaceAll(b64, "/", `\/`) + `"}`},
		{"url_encoded_b64", "q=" + url.QueryEscape(b64)},
		{"mime_wrapped_b64", b64[:12] + "\r\n" + b64[12:24] + "\r\n" + b64[24:]},
		{"json_escaped_mime_b64", `{"d":"` + b64[:12] + `\r\n` + b64[12:] + `"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := sc.newStream()
			_, cut := st.feed([]byte(tc.body), true)
			if !cut || !st.found.withheld {
				t.Fatalf("%s bypassed stream scrub (cut=%v withheld=%v)", tc.name, cut, st.found.withheld)
			}
			if _, ok := sc.scrubHeader(tc.body); ok {
				t.Fatalf("%s bypassed header scrub", tc.name)
			}
		})
	}
}

func TestV110EgressSSRFAndDNSRebindingGuard(t *testing.T) {
	nonPublic := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
		"::1", "::", "fe80::1", "fc00::1", "fd12::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
		// An IPv4 address inside an IPv6 one (6to4, Teredo, IPv4-compatible),
		// and what is set aside (2026-12-22).
		"192.88.99.1", "192.0.0.8", "2002:7f00:1::", "2002:808:808::1", "2001:0:7f00:1::1", "2001:2::1", "2001:10::1", "2001:1ff::1", "2001:db8::1", "3fff::1", "3fff:fff::1", "5f00::1", "::7f00:1", "::808:808", "64:ff9b::808:808", "64:ff9b:1::1", "100::1", "100:0:0:1::1", "fec0::1", "ff02::1", "4000::1", "1fff::1",
	}
	for _, s := range nonPublic {
		ip := netip.MustParseAddr(s)
		if isPublicIP(ip) {
			t.Errorf("non-public IP %s falsely accepted as public", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "2001:200::1", "2001:4860:4860::8888", "2003::1", "2a00:1450:4001::1", "3ffe::1", "192.88.98.1"} {
		ip := netip.MustParseAddr(s)
		if !isPublicIP(ip) {
			t.Errorf("public IP %s falsely rejected", s)
		}
	}

	// Dual-A DNS rebinding record (one public, one loopback) must be refused.
	orig := testLookupIP
	t.Cleanup(func() { testLookupIP = orig })
	testLookupIP = func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, err := resolvePublicIPs(context.Background(), "rebind.example"); err == nil {
		t.Fatal("dual-record DNS rebinding host was not refused")
	}

	testLookupIP = func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}
	if _, err := resolvePublicIPs(context.Background(), "metadata.example"); err == nil {
		t.Fatal("metadata IP host was not refused")
	}

	if err := publicAddrControl("tcp4", "127.0.0.1:443", nil); err == nil {
		t.Fatal("publicAddrControl allowed loopback")
	}
	if err := publicAddrControl("tcp6", "[::ffff:169.254.169.254]:443", nil); err == nil {
		t.Fatal("publicAddrControl allowed mapped metadata IP")
	}
	if err := publicAddrControl("tcp4", "1.1.1.1:443", nil); err != nil {
		t.Fatalf("publicAddrControl rejected public IP: %v", err)
	}
}

func TestV110WriteNoticeTruncatesOnFailure(t *testing.T) {
	dir := t.TempDir()
	rpath := filepath.Join(dir, "receipts.jsonl")
	f, err := os.OpenFile(rpath, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := f.Stat()
	sp := &SwapPoint{
		cfg:   &Config{ReceiptsPath: rpath, ReceiptKey: make([]byte, 32)},
		rf:    f,
		rfi:   fi,
		rprev: "start",
	}
	// Close file handle so Write fails; notice state must not advance.
	f.Close()
	sp.writeNotice(&dec{rn: 1}, found{value: true})
	if sp.rn != 0 || sp.rprev != "start" || len(sp.roffs) != 0 {
		t.Fatalf("writeNotice advanced state on closed file: rn=%d rprev=%s roffs=%d", sp.rn, sp.rprev, len(sp.roffs))
	}
}

func TestV110Sqlite3OptionTracking(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"app.db", "-screenwidth", "80"},
		{"app.db", "-key", "secret"},
		{"app.db", "-interactive", "select 1;"},
	} {
		if msg := listedRefusal("sqlite3", args, dir); msg == "" {
			t.Errorf("sqlite3 %v was not refused", args)
		}
	}
	if msg := listedRefusal("sqlite3", []string{"-screenwidth", "80", "app.db", "select 1;"}, dir); msg != "" {
		t.Errorf("valid sqlite3 with -screenwidth 80 + SQL refused: %s", msg)
	}
}
