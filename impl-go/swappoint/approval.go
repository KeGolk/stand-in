package swappoint

import (
	"bytes"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

var approverClient = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func cleanReason(s string) string {
	var b strings.Builder
	inRun := false
	for _, r := range s {
		if unseen(r) {
			if !inRun {
				b.WriteByte(' ')
			}
			inRun = true
			continue
		}
		inRun = false
		b.WriteRune(r)
	}
	out := b.String()
	if utf8.RuneCountInString(out) > 500 {
		rs := []rune(out)
		out = string(rs[:500])
	}
	return out
}

func agentSays(req *Request) *string {
	v, n := req.get("STI-Reason")
	if n == 0 || v == "" {
		return nil
	}
	s, ok := decodeURIComponentStrict(v)
	if !ok {
		return nil
	}
	c := cleanReason(s)
	return &c
}

// passIDRe is a pass id as section 8.2 has it: 16 lowercase hex digits.
var passIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// perRequest are headers that only say which try or trace a request is.
var perRequest = map[string]bool{"traceparent": true, "tracestate": true, "sentry-trace": true, "x-request-id": true, "x-stainless-retry-count": true}

// headersHash is what a remembered read is tied to besides its card (section
// 8): the headers as they go upstream, which the card does not show. With one
// more or another one ("Sudo: root", say) the same read can be answered as
// another user or with more in it, so it is asked again. Left out are the ones
// the swap point writes itself, the ones it never sends on, and perRequest.
func headersHash(hs []Header, s *Site) string {
	var lines []string
	for _, h := range hs {
		ln := strings.ToLower(h.Name)
		switch {
		case hopHeaders[ln], strings.HasPrefix(ln, "sti-"), ln == "range", ln == "if-range", perRequest[ln],
			s.SigV4 != nil && sigv4Writes[ln], s.Basic != nil && ln == "authorization",
			s.SigV4 == nil && s.Basic == nil && !s.isQuery() && strings.EqualFold(ln, s.Header):
			continue
		}
		lines = append(lines, ln+":"+h.Value+"\n")
	}
	sort.Strings(lines)
	return sha256hex([]byte(strings.Join(lines, "")))
}

// approve runs step 9: the card, the approver's answer, remembered reads. At
// most one card per root grant (or for all local agents) and key waits at a
// time (section 8), however many grants an agent derives. A remembered read is
// its holder key's own, and with the same headers only.
func (sp *SwapPoint) approve(d *dec) *refusal {
	origin := "https://" + d.host
	digest := sha256hex([]byte(jsArray(d.key.Name, d.consumer, d.method, origin, d.rest, d.bodySHA)))
	read := isRead(d.method)
	slot, holder := "local\x00"+d.key.Name, "local"
	if d.remote {
		slot, holder = d.links[0].id+"\x00"+d.key.Name, d.links[len(d.links)-1].cnf.thumb
	}
	rememberAs := ""
	if read {
		rememberAs = digest + " " + headersHash(d.req.Headers, &d.key.Site) + " " + holder
	}
	sp.mu.Lock()
	if r := sp.remember[rememberAs]; read && r != nil && r.until > sp.nowMs() && r.uses > 0 {
		r.uses--
		sp.mu.Unlock()
		d.approved = digest
		return nil
	}
	if sp.pending[slot] {
		sp.mu.Unlock()
		return refuse("approval-timeout", "a card for this agent and key is already waiting for the user")
	}
	sp.pending[slot] = true
	sp.mu.Unlock()
	defer func() {
		sp.mu.Lock()
		delete(sp.pending, slot)
		sp.mu.Unlock()
	}()
	o := newObj().str("name", d.key.Name).str("method", d.method).str("origin", origin).str("consumer", d.consumer).
		str("path", d.rest).str("body_sha256", d.bodySHA).num("body_bytes", int64(len(d.req.Body)))
	if as := agentSays(d.req); as != nil {
		o.str("agent_says", *as)
	} else {
		o.null("agent_says")
	}
	card := o.str("exposure", "E0").str("digest", digest).bytes()

	resp, err := approverClient.Post(sp.cfg.ApproverURL, "application/json", bytes.NewReader(card))
	if err != nil {
		return refuse("approval-timeout", "the approver did not answer in time")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 {
		return refuse("approval-timeout", "the approver did not answer in time")
	}
	ans, err := parseObj(body)
	if err != nil {
		return refuse("approval-timeout", "the approver did not answer in time")
	}

	sp.mu.Lock()
	defer sp.mu.Unlock()
	now := sp.now()
	if n := sp.names[d.consumer]; n != nil {
		n.until = max(n.until, now+passLife)
	}
	said := ans // what decides: the answer, or with device keys the signed claims
	pass := ""
	if sp.hadDevices {
		tok, _ := asStr(ans["jws"])
		j, err := parseJWS(tok)
		if err != nil {
			return refuse("approval-denied", "only a signed approval counts here")
		}
		signed := false
		for _, k := range sp.devices {
			if j.verify(k) {
				signed = true
				break
			}
		}
		if !signed {
			return refuse("approval-denied", "the approval is not signed by a registered device")
		}
		if j.typ() != "sti-approval+jwt" {
			return refuse("approval-denied", "the approval is not an sti-approval+jwt")
		}
		c := j.claims
		if dec, _ := asStr(c["decision"]); dec != "allow" && dec != "deny" {
			return refuse("approval-denied", "the signed approval does not say allow or deny")
		}
		aud, _ := asStr(c["aud"])
		iat, ok1 := asInt(c["iat"])
		exp, ok2 := asInt(c["exp"])
		jti, ok3 := asStr(c["jti"])
		if aud != sp.cfg.Audience || !ok1 || !ok2 || !ok3 || jti == "" || iat > now+120 || iat < now-120 ||
			exp <= now || exp-iat > 300 || !j.inTime(now) || sp.approvalJTIs[jti] != 0 {
			return refuse("approval-denied", "the signed approval is not valid here and now")
		}
		sp.useApprovalJTI(jti, exp, now)
		// On the receipt whatever it says: its jti is used up, and a restart
		// reads that from the log (section 9).
		d.approval = tok
		said = c
	} else if p, ok := asStr(ans["pass"]); ok && passIDRe.MatchString(p) {
		// Section 8.2: an unsigned answer may name the pass that gave it.
		pass = p
	}
	switch dec, _ := asStr(said["decision"]); dec {
	case "allow":
	case "deny":
		return refuse("approval-denied", "the approver said no")
	default:
		return refuse("approval-timeout", "the answer was neither allow nor deny")
	}
	if dg, _ := asStr(said["digest"]); dg != digest {
		return refuse("approval-denied", "the approval was for another request")
	}
	// An answer whose remember or uses is not a whole number is not remembered.
	remember, keep := asInt(said["remember"])
	uses := int64(20)
	if u, has := said["uses"]; has {
		n, ok := asInt(u)
		uses, keep = n, keep && ok
	}
	// A pass never approves an "always ask" key, and its answer is never
	// remembered: a pass revoked at the approver stops the next request. No
	// answer for an "always ask" key is remembered either.
	if pass != "" && d.key.AlwaysAsk {
		return refuse("approval-denied", "a pass cannot approve a key marked always ask")
	}
	d.approved = digest
	d.pass = pass
	if read && keep && remember > 0 && pass == "" && !d.key.AlwaysAsk {
		if remember > 3600 {
			remember = 3600
		}
		if uses > 20 {
			uses = 20
		}
		if uses > 1 {
			sp.remember[rememberAs] = &remembered{until: sp.nowMs() + remember*1000, uses: uses - 1}
		}
	}
	return nil
}

// useApprovalJTI remembers a used approval until it would have expired
// anyway; past its exp it is refused for that reason. Caller holds mu.
func (sp *SwapPoint) useApprovalJTI(jti string, exp, now int64) {
	if len(sp.approvalJTIs) >= 4096 {
		for k, e := range sp.approvalJTIs {
			if e <= now {
				delete(sp.approvalJTIs, k)
			}
		}
	}
	sp.approvalJTIs[jti] = exp
}
