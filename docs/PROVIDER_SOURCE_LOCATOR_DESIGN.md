# Provider Source Locator V0.1

## Scope

The offline-only source locator builder validates a candidate HTTPS source URL against one immutable Core endpoint identity. It performs no DNS lookup, socket operation, HTTP request, redirect, file access or network I/O.

## Invariants

- Exact canonical hostname and effective port must match the endpoint identity.
- URL userinfo, query, fragment, controls, backslashes, IP literals and non-HTTPS schemes are rejected.
- Hostname and path use the existing strict canonicalization rules from provider endpoint identity.
- The path must be inside the endpoint path prefix using a segment boundary; prefix lookalikes are rejected.
- The immutable locator binds provider ID, endpoint ID/revision, endpoint identity digest, canonical URL and its own SHA-256 digest.
- Syntactic locator validity does not establish provider ownership, publisher authenticity, DNS safety, transport security or claim truth.

## Trust and activation boundary

The endpoint trust snapshot is still empty. This module does not consult or mutate trust, enroll an origin, perform DNS/IP validation, acquire bytes, validate content type/digest, reserve durable audit, access credentials, call a provider or dispatch work. No network capability is exposed.

Future Core integration must additionally require independently authenticated owner-approved origin trust, safe DNS/IP resolution and pinning, bounded transport, exact byte capture, artifact digest verification and audit reservation before any network side effect.
