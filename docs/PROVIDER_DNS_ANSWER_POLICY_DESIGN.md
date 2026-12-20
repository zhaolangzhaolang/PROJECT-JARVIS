# Provider DNS Answer-Set Policy V0.1

## Scope

This is an offline policy layer over a caller-supplied complete A/AAAA answer tuple. It defines an injected resolver protocol for deterministic tests and future Core integration. No operating-system resolver, DNS library, socket, HTTP client or production transport is implemented.

## Contract

- Resolver protocol accepts only the canonical hostname and returns a tuple containing the complete A and AAAA answer set.
- The tuple must contain 1–16 unique string IP literals.
- Every answer is independently checked by the offline public-destination classifier.
- If any answer is malformed, special-use, private, loopback, link-local, multicast, reserved or otherwise non-global, the entire answer set is rejected. Unsafe entries are never filtered out while retaining safe entries.
- The immutable result binds provider ID, endpoint ID/revision, endpoint identity digest, source locator digest, canonical hostname and all validated addresses.
- A locator from another endpoint identity/revision is rejected.
- Resolver exceptions are converted to a stable sanitized error.

## Important limitations

This result is a validation snapshot, not proof of DNS authenticity, provider ownership, freshness, or a socket pin. It does not protect against DNS rebinding by itself. Any future transport must use a controlled resolver, revalidate immediately before connection, pin the selected validated IP for that connection, preserve TLS SNI/hostname verification and HTTP Host, and prevent the HTTP client from performing another unconstrained lookup.

No production DNS resolver, socket connector, HTTP client, redirects, cookies, credentials, source download, model call or dispatch is present. The provider origin trust snapshot remains empty.
