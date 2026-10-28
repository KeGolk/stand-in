package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
)

const base62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func randBase62(n int) string {
	out := make([]byte, 0, n)
	buf := make([]byte, 64)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			panic("no randomness")
		}
		for _, b := range buf {
			if b < 248 { // 248 = 62*4, so b%62 is uniform
				out = append(out, base62[b%62])
				if len(out) == n {
					break
				}
			}
		}
	}
	return string(out)
}

func handleCheck(body string) string {
	h := sha256.Sum256([]byte(body))
	x := binary.BigEndian.Uint64(h[:8]) % 56800235584 // 62^6
	d := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		d[i] = base62[x%62]
		x /= 62
	}
	return string(d)
}

func mintHandle(name string) string {
	body := "sti1_" + name + "_" + randBase62(24)
	return body + handleCheck(body)
}

func handleCheckOK(h string) bool {
	if len(h) < 36 {
		return false
	}
	return handleCheck(h[:len(h)-6]) == h[len(h)-6:]
}

type hmatch struct{ start, end int }

func isNameChar(c byte) bool { return c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' }

// findHandles finds handles the way the section 5.1 pattern does, with its
// lookbehind, lookahead and backtracking over the name.
func findHandles(s string) []hmatch {
	var out []hmatch
	i := 0
	for i+5 <= len(s) {
		j := indexFrom(s, "sti1_", i)
		if j < 0 {
			break
		}
		if j > 0 && isAlnum(s[j-1]) {
			i = j + 1
			continue
		}
		if e, ok := matchHandleAt(s, j); ok {
			out = append(out, hmatch{j, e})
			i = e
			continue
		}
		i = j + 1
	}
	return out
}

func indexFrom(s, sub string, from int) int {
	for k := from; k+len(sub) <= len(s); k++ {
		if s[k:k+len(sub)] == sub {
			return k
		}
	}
	return -1
}

func matchHandleAt(s string, p int) (int, bool) {
	n := p + 5
	if n >= len(s) || s[n] < 'A' || s[n] > 'Z' {
		return 0, false
	}
	run := 0
	for run < 64 && n+run < len(s) && isNameChar(s[n+run]) {
		run++
	}
	for L := run; L >= 1; L-- {
		u := n + L
		if u >= len(s) || s[u] != '_' {
			continue
		}
		e := u + 1 + 30
		if e > len(s) {
			continue
		}
		ok := true
		for k := u + 1; k < e; k++ {
			if !isAlnum(s[k]) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if e < len(s) && isAlnum(s[e]) {
			continue
		}
		return e, true
	}
	return 0, false
}
