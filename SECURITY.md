# Security policy

Stand-in is a protocol for keeping secrets away from AI agents, so a flaw in the spec, the suites or an
implementation comes before every other piece of work.

## Report a vulnerability

Never open a public issue, pull request or discussion for a security problem, and never paste a real password, key
or token anywhere. Use a made-up value; a planted random value is the best proof of concept.

- **On GitHub:** the repository's **Security** tab, **Report a vulnerability** (once the repository is public).
- **By email:** security@ivanm.dev. Send a summary first; the details follow over a channel you both agree on.
- **Include:** the commit, which part (the spec, `poc/`, `impl-go/`, `conformance/`), the steps, what you expected
  and what happened, and whether a value, a handle or an approval was exposed and where it ended up.

## What happens next

| Step | Promise |
| --- | --- |
| First answer | Within 7 days, usually within 72 hours |
| Triage and severity (CVSS 4.0) | Within 7 days |
| Fix, critical or high (a value disclosed, a refusal or approval bypassed) | Within 14 days |
| Fix, medium or low | Within 60 days |
| Advisory | With the fix, or 90 days after the report, whichever comes first |

Every fix comes with a conformance case or unit test that failed on the old code, in both implementations, and a
planted-value leak check when it touches how values are handled. You are credited unless you ask not to be. There is
no bounty budget.

## In scope

- A value, or a usable handle, reaching the agent, a receipt, a log or any host its policy does not name, in either
  implementation or under any rule of the spec.
- A handle swapped anywhere but its site, a refusal that should happen and does not, an approval that is not bound
  to the request it approved.
- A case in the suite that passes an implementation it should fail.

## Out of scope

- The implementations in this repository are test implementations: they read the harness config and talk to the
  harness's plain-HTTP upstream. Deployment hardening of a production swap point belongs to that product
  (Hushporter's is in its own repository).
