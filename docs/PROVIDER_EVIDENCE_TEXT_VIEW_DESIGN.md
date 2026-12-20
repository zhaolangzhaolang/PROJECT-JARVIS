# Provider Evidence Text View — Strict UTF-8 Derivation

Status: V0.1 derived-text primitive. Original source bytes remain authoritative.

## Supported input

- Immutable caller-supplied `bytes` only.
- Exact media type `text/plain` only.
- Strict UTF-8 decoding only, with no replacement characters, normalization, line-ending conversion, trimming, truncation or re-encoding changes.
- Non-empty source, hard maximum 5 MiB; caller cannot raise the global limit.
- NUL bytes are rejected. Other non-printing C0/C1 controls and Unicode bidirectional controls are detected and flagged, not silently removed.

The result contains the decoded text, SHA-256 of original bytes, SHA-256 of UTF-8 text bytes, exact byte lengths, line count, encoding and control-character warning flags. UTF-8 round-trip equality is mandatory.

## Deliberately unsupported

No HTML, PDF, JSON, Markdown, XML, office documents, archives, OCR, decompression, macros, scripts, embedded resources, URL retrieval or browser rendering. These formats require independent parser threat models and resource limits before support.

## Display requirements

The text is untrusted. A future UI must render it as inert text nodes, visibly flag bidi/control characters, preserve original bytes separately, and never treat the text view as HTML or as a verified claim. The extracted-text digest is distinct metadata even though strict UTF-8 round-trip currently makes it equal to the source digest for text/plain input.

This primitive does not establish source origin, publisher identity, completeness, applicability or claim truth. It grants no owner authority and cannot approve egress.
