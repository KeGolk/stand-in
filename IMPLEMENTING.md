# Implementing Stand-in

## Follow one API call

Suppose a maps client needs a geocoding result. Its policy binds the name
`MAPS_KEY` to the host `maps.googleapis.com` and the query parameter `key`.
The client obtains a handle minted by its swap point. It sends this request
to that swap point, putting the handle in place of the marker below.

```http
GET /maps.googleapis.com/maps/api/geocode/json?address=Belgrade&key=<handle> HTTP/1.1
```

The swap point checks the host, the position of the handle and the rest of the
policy in the order given in section 7.4. Once authorized, it records a receipt
before forwarding. The maps service receives a request for
`/maps/api/geocode/json` with the real value encoded in the `key` parameter.
The client receives the scrubbed response. The harness lets you observe this
exchange using a loopback server and synthetic values. The wire example is in
[Appendix A of the specification](SPEC.md#appendix-a-wire-examples).

## Connect a test build

1. Accept a configuration path as one argument. The harness writes a mode-0600
   JSON file containing synthetic key policies, a receipts path, and the other
   settings for the selected binding. Validate the configuration before serving.
2. For HTTP, listen on a free loopback port and print
   `listening http://127.0.0.1:PORT` when ready. Send upstream traffic to the
   supplied `upstream` URL, preserving the destination host as the first path
   component. Send approval requests to the supplied approver.
3. Implement the harness clock, rotation and receipt controls in the test
   build only. The suite restarts a swap point on the same receipt log and
   checks that quotas, custodian statements and used approvals and proofs
   survive the restart.
4. For the optional MCP binding, speak JSON-RPC on standard input and output.
   For the optional run binding, accept the appended
   `run NAME... -- PROGRAM [ARGS...]` arguments. Its child programs and working
   directory are fixtures supplied by the suite.

The full configuration and control responses are in
[section 11.1](SPEC.md#111-harness-interface).

## Run the suites

From the repository root with Node 22 or newer, test the required HTTP
binding with one command. Replace the example executable with its absolute path.

```sh
node conformance/run.mjs -- /absolute/path/to/your-http-adapter --config '{config}'
```

The suite replaces the literal `{config}` with each temporary file path.
For each optional binding your product implements, run its suite separately.

```sh
node conformance/mcp.mjs -- /absolute/path/to/your-mcp-adapter --config '{config}'
node conformance/cli.mjs -- /absolute/path/to/your-run-adapter --config '{config}'
```

Run the full suite for each conformance claim. Check its exit status, case
count and leak check. The positive control must find the planted value on
the designated upstream or child side. The agent-visible outputs and receipts
must be clean. A filtered run helps debug an individual case.
