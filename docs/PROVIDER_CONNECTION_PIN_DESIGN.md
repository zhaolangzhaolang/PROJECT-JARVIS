# Provider Connection Pin Plan V0.1

## Scope

This module builds an immutable connection-parameter plan from a provider endpoint identity, its exact source locator and a previously validated complete DNS answer snapshot. It does not connect, resolve DNS, perform TLS, send HTTP or create a socket.

## Binding requirements

- The locator and DNS snapshot must bind to the exact provider ID, endpoint ID, endpoint revision and endpoint identity digest.
- The DNS snapshot must also bind to the exact locator digest and canonical hostname.
- The selected connect IP must be one and only one member of the validated complete answer set.
- The connection address is the validated IP literal, while TLS SNI/certificate hostname and HTTP authority remain the original canonical hostname (and non-default port where applicable).
- HTTPS is mandatory; the resulting plan is immutable.
- The injected PinnedConnectorProtocol is only an interface contract. There is no production connector.

## Critical limitation

An immutable plan alone does not prevent a transport from ignoring it or performing a second DNS lookup. Any future real connector must be separately designed and tested to connect directly to the pinned IP while preserving TLS hostname verification, avoid proxy/alternate-resolution bypass, enforce egress policy and bind the resulting socket to the plan. This module is not a network authorization or capability.

No sockets, DNS, TLS, HTTP, redirects, credentials, provider calls, source downloads or dispatch are implemented.
