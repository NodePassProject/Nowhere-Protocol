```text
Nowhere Protocol
================

NW3 is an open protocol for authenticated transport
of TCP streams and addressed UDP datagrams. It uses
TLS 1.3 or QUIC, with "nw3" as the negotiated ALPN.

Contents
--------
README.md    Protocol summary and licensing details
PROTOCOL.md  NW3 framing, state and transport rules
LICENSE      Creative Commons Attribution 4.0 terms

Vector opens a connection to Portal, which verifies
its credentials and forwards traffic. Each TCP Flow
relays a byte stream between Vector and one target.
A UDP Flow sends datagrams to multiple destinations
and preserves the source address of each UDP reply.

NW3 defines authentication, Flow setup, forwarding,
and optional Morph masking. The Rust implementation
is provided by the NodePassProject/Nowhere project.

License
-------
Copyright (c) 2026 NodePassProject. SPDX: CC-BY-4.0

The specification uses Creative Commons Attribution
4.0 International. LICENSE contains the full terms.

Independent implementations may be distributed with
their own licenses, including proprietary licenses.
```
