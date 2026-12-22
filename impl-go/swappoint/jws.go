package swappoint

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"strings"
)

type pubKey struct {
	key   *ecdsa.PublicKey
	thumb string // RFC 7638 thumbprint, base64url
	x, y  string
}

// parseJWK accepts a P-256 public JWK. A private member is refused.
func parseJWK(v any) (*pubKey, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("jwk is not an object")
	}
	if _, has := m["d"]; has {
		return nil, errors.New("jwk holds a private key")
	}
	kty, _ := asStr(m["kty"])
	crv, _ := asStr(m["crv"])
	xs, _ := asStr(m["x"])
	ys, _ := asStr(m["y"])
	if kty != "EC" || crv != "P-256" {
		return nil, errors.New("jwk is not EC P-256")
	}
	xb, err1 := b64uDec(xs)
	yb, err2 := b64uDec(ys)
	if err1 != nil || err2 != nil || len(xb) != 32 || len(yb) != 32 {
		return nil, errors.New("jwk coordinates")
	}
	raw := append([]byte{4}, append(xb, yb...)...)
	if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
		return nil, errors.New("jwk point not on curve")
	}
	pk := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
	tp := `{"crv":"P-256","kty":"EC","x":"` + xs + `","y":"` + ys + `"}`
	return &pubKey{key: pk, thumb: sha256b64u([]byte(tp)), x: xs, y: ys}, nil
}

func (p *pubKey) jwkJSON() []byte {
	return newObj().str("kty", "EC").str("crv", "P-256").str("x", p.x).str("y", p.y).bytes()
}

type jws struct {
	header       map[string]any
	claims       map[string]any
	signingInput string
	sig          []byte
}

// parseJWS splits and decodes a compact JWS. It checks the shape, not the
// signature: two JSON objects, read strictly; ES256 only; and no crit, which
// lists header members a reader must understand or refuse the JWS (RFC 7515
// 4.1.11), and Stand-in defines none.
func parseJWS(s string) (*jws, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	hb, err := b64uDec(parts[0])
	if err != nil {
		return nil, errors.New("header encoding")
	}
	pb, err := b64uDec(parts[1])
	if err != nil {
		return nil, errors.New("payload encoding")
	}
	sb, err := b64uDec(parts[2])
	if err != nil || len(sb) != 64 {
		return nil, errors.New("signature encoding")
	}
	h, err := strictObj(hb)
	if err != nil {
		return nil, errors.New("header json")
	}
	c, err := strictObj(pb)
	if err != nil {
		return nil, errors.New("payload json")
	}
	if alg, _ := asStr(h["alg"]); alg != "ES256" {
		return nil, errors.New("alg is not ES256")
	}
	if _, has := h["crit"]; has {
		return nil, errors.New("a JWS with crit is not taken")
	}
	return &jws{header: h, claims: c, signingInput: parts[0] + "." + parts[1], sig: sb}, nil
}

// inTime says whether a JWT may be used at now, by nbf and exp (RFC 7519
// 4.1.4, 4.1.5). They count wherever a signer put them, also where Stand-in
// names neither (a proof's exp).
func (j *jws) inTime(now int64) bool {
	if v, has := j.claims["nbf"]; has {
		if t, ok := asNum(v); !ok || t > float64(now+60) {
			return false
		}
	}
	if v, has := j.claims["exp"]; has {
		if t, ok := asNum(v); !ok || t <= float64(now) {
			return false
		}
	}
	return true
}

func (j *jws) typ() string { t, _ := asStr(j.header["typ"]); return t }

func (j *jws) verify(k *pubKey) bool {
	h := sha256.Sum256([]byte(j.signingInput))
	r := new(big.Int).SetBytes(j.sig[:32])
	s := new(big.Int).SetBytes(j.sig[32:])
	return ecdsa.Verify(k.key, h[:], r, s)
}

type privKey struct {
	key *ecdsa.PrivateKey
	pub *pubKey
}

func newPrivKey() (*privKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	k.X.FillBytes(xb)
	k.Y.FillBytes(yb)
	m := map[string]any{"kty": "EC", "crv": "P-256", "x": b64u(xb), "y": b64u(yb)}
	p, err := parseJWK(m)
	if err != nil {
		return nil, err
	}
	return &privKey{key: k, pub: p}, nil
}

func (k *privKey) sign(header, payload []byte) (string, error) {
	in := b64u(header) + "." + b64u(payload)
	h := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k.key, h[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64u(sig), nil
}
