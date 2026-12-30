package swappoint

// The product API: what a gate built on this package (the Linux and Windows
// Hushporter gates) uses in place of the harness config. A policy is the
// harness config's shape with nothing secret in it: the values and the
// receipt key come from the product's vault through Values, every receipt is
// on disk before its request leaves, and the harness's members (the plain-HTTP
// upstream, test routes) are refused. Closed world: any other member stops the
// start.
//
// Where the policy's bytes come from is the product's duty: a policy the agent
// can write lets it name its own host for a key (section 7.7). Keep it where
// only the user, through the gate, can change it (the vault, or a root-owned
// file), and pass the bytes.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
)

// Values gives the swap point what it must never read from a file: each key's
// value, by name, and the receipt log's HMAC key (at least 32 bytes).
type Values interface {
	Value(name string) ([]byte, error)
	ReceiptKey() ([]byte, error)
}

var (
	policyMembers   = map[string]bool{"stand_in_policy": true, "audience": true, "public_url": true, "relay": true, "local_names": true, "custodian": true, "approver": true, "receipts": true, "handle_ttl": true, "max_body": true, "keys": true, "note": true}
	receiptsMembers = map[string]bool{"path": true, "head": true}
)

// ParsePolicy reads a policy ({"stand_in_policy": 1, ...}) and asks v for the
// values of the keys it names.
func ParsePolicy(raw []byte, v Values) (*Config, error) {
	m, err := strictObj(raw)
	if err != nil {
		return nil, errors.New("the policy is not a JSON object, each member once")
	}
	if n, ok := asInt(m["stand_in_policy"]); !ok || n != 1 {
		return nil, errors.New("not a Stand-in policy (stand_in_policy: 1)")
	}
	for k := range m {
		if !policyMembers[k] {
			return nil, fmt.Errorf("the policy member %q is not known here", k)
		}
	}
	rc, ok := m["receipts"].(map[string]any)
	if !ok {
		return nil, errors.New("receipts")
	}
	for k := range rc {
		if !receiptsMembers[k] {
			return nil, fmt.Errorf("receipts.%s is not known here (the receipt key comes from the vault)", k)
		}
	}
	rk, err := v.ReceiptKey()
	if err != nil || len(rk) < 32 {
		return nil, errors.New("the vault gave no receipt key of 32 bytes or more")
	}
	rc["key_hex"] = hex.EncodeToString(rk)
	kl, ok := m["keys"].([]any)
	if !ok {
		return nil, errors.New("keys")
	}
	for i, x := range kl {
		km, ok := x.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("keys[%d] is not an object", i)
		}
		if _, has := km["value"]; has {
			return nil, fmt.Errorf("keys[%d] holds a value: a policy never does, values come from the vault", i)
		}
		name, _ := asStr(km["name"])
		if !nameRe.MatchString(name) {
			return nil, fmt.Errorf("keys[%d]: name", i)
		}
		val, err := v.Value(name)
		if err != nil {
			return nil, fmt.Errorf("keys[%d]: the vault gave no value for it", i)
		}
		km["value"] = string(val)
	}
	c, err := configFrom(m)
	if err != nil {
		return nil, err
	}
	c.SyncReceipts = true
	return c, nil
}

// New starts a swap point from a Config: it opens the receipt log, and with no
// harness upstream checks what real egress needs (section 7.7).
func New(c *Config) (*SwapPoint, error) { return newSwapPoint(c) }

// Serve answers the HTTP binding on ln until ln is closed. Unless the
// config is a relay's, only loopback peers are served, and only what they ask at
// this swap point's own address (section 7.1; local_names adds names).
func (sp *SwapPoint) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go sp.serveConn(c)
	}
}

// Close syncs and closes the receipt log. Requests after it are refused
// (audit-failed), as with a full disk.
func (sp *SwapPoint) Close() { sp.closeReceipts() }
