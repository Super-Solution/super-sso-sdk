# Super SSO Verify for Go

`ssoverify` is the resource-server half of Super SSO Agent Identity. It accepts
an incoming `Authorization: DPoP <OAI>` request only after verifying:

- the issuer's signature, Ed25519, ES256 or ML-DSA-65, through a bounded, rotation-aware JWKS cache;
- exact issuer, audience, token class and lifetime;
- the accountable Human (`owner.sub`) and Agent (`sub`) subject shapes;
- the Agent's DPoP signature, of either kind, `cnf.jkt`, `ath`, method and external URL;
- an atomic replay claim for the proof `jti`;
- a non-widening, bounded delegation chain for capability and project sets.

The package uses only the Go standard library. It never receives an Agent
private key and it does not make an authorization decision for the application:
the returned final-hop capabilities still have to be intersected with the
resource server's own grants.

```sh
go get github.com/Super-Solution/super-sso-sdk/backends/go/ssoverify
```

For the access token of a plain sign-in, any JWT library with your issuer's
`/.well-known/jwks.json` will do; a Go helper for it is not written yet.

## Middleware

```go
replay := ssoverify.NewMemoryReplayStore(10_000) // single replica / local only

verifier, err := ssoverify.New(ssoverify.Config{
    Issuer:      "https://sso.supersolution.io",
    Audience:    "tasks-api",
    ReplayStore: replay,
})
if err != nil {
    log.Fatal(err)
}

protected := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    principal, ok := ssoverify.PrincipalFromContext(r.Context())
    if !ok || !slices.Contains(principal.Capabilities, "worker_write") {
        http.Error(w, "forbidden", http.StatusForbidden)
        return
    }
    // Also confirm principal.AgentID / Projects against this service's grants.
    w.WriteHeader(http.StatusNoContent)
}))
```

The middleware returns the same generic `401 unauthorized` for every invalid
credential. `VerificationError.Failure` is suitable for bounded internal
metrics; do not return its wrapped cause to a caller.

## Production requirements

- Implement `ReplayStore` with a shared atomic `SET NX`-style store when the
  service has multiple replicas. `MemoryReplayStore` deliberately makes no
  cross-process promise and fails closed when its bound is full.
- The default external URL is built from the request TLS state, Host and path;
  it never trusts `Forwarded` or `X-Forwarded-*`. Behind a trusted TLS proxy,
  provide `Config.ExternalURL` that derives the public URL only from headers
  sanitized by that proxy.
- Issuer and JWKS endpoints require HTTPS. Loopback HTTP is available only with
  the explicit `AllowInsecureLoopbackIssuer` development switch.
- JWKS redirects are disabled. Unknown key ids trigger a rate-bounded refresh;
  unavailable or malformed JWKS fails closed.

## Post-quantum signatures

ML-DSA-65 needs Go 1.27, whose standard library has it. Built with an older Go,
this package skips such keys in the issuer's JWKS and verifies the rest. A DPoP
proof with an ML-DSA-65 key is about 8.3 KB: raise the header limit of a proxy
in front (nginx: `large_client_header_buffers 4 16k`).

## Validate

```bash
gofmt -l .
go vet ./...
go test -race ./...
```

Run those in `backends/go`.

The delegation cases in `conformance/oai-delegation.v1.json` are the ones the
Super SSO service tests itself with. A change to them is a change to the wire
format and has to be made in both places.

## Delegated tokens

`VerifyDelegated` accepts the token an Agent or application gets when a person
lets it act for them (`typ: at+jwt`). It returns the person, the actor chain,
the delegated permissions and any resource narrowing.

```go
principal, err := verifier.VerifyDelegated(ctx, request, false)
if err != nil {
    // 401
}
if !principal.Allows("docs.read") || !principal.AllowsResource(docID) {
    // 403
}
// Then check, as you already do, that principal.UserID may read docID.
```

Pass `true` as the last argument to accept only key-bound (DPoP) tokens.
