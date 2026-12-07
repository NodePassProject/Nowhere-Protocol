# Nowhere Protocol (NW3)

NW3 provides authenticated TCP and addressed UDP forwarding over TLS/TCP and
QUIC. A **Vector** initiates the connection and its business Flows. A **Portal**
authenticates the Vector and forwards its traffic. A **Flow** carries one
reliable TCP byte stream or one association for UDP datagrams. A UDP Flow can
carry datagrams for multiple addresses.

## Contents

- [Conventions](#conventions)
- [Roles and connections](#roles-and-connections)
- [Transports](#transports)
- [Morph](#morph)
  - [Morph keys](#morph-keys)
  - [Morph TCP Prelude](#morph-tcp-prelude)
  - [TCP Prelude admission and replay](#tcp-prelude-admission-and-replay)
  - [Morph UDP envelope](#morph-udp-envelope)
  - [Morph ciphers](#morph-ciphers)
  - [Morph grades](#morph-grades)
- [Authentication](#authentication)
- [Connection establishment](#connection-establishment)
- [Flow setup](#flow-setup)
  - [Address encoding](#address-encoding)
  - [SetupResult](#setupresult)
- [TCP forwarding](#tcp-forwarding)
- [UDP forwarding](#udp-forwarding)
  - [UDP over TLS](#udp-over-tls)
  - [QUIC UDP control stream](#quic-udp-control-stream)
- [QUIC UDP frames](#quic-udp-frames)
  - [Base word and layouts](#base-word-and-layouts)
  - [Fragmentation and reassembly](#fragmentation-and-reassembly)
- [Connection lifecycle](#connection-lifecycle)

## Conventions

All multibyte NW3 integers are unsigned and big-endian. Sizes and offsets count
bytes unless stated otherwise. `||` concatenates byte strings and `[a..b)`
includes offset `a` through `b - 1`. In formulas, `HMAC-SHA256(key, data)`
takes the key first. Quoted cryptographic labels are exact ASCII bytes without
terminators. Layouts show fields in wire order. Field labels give their
encoded widths. NW3 adds length and type fields only where specified.

Client and server describe the underlying TLS or QUIC roles. Upload travels
from Vector toward the target. Download travels in the reverse direction.

## Roles and connections

Vector opens a carrier connection and initiates its Flows. Portal authenticates
Vector and forwards each admitted Flow. The TCP Request selects one target
for the lifetime of that Flow. A UDP Request opens an association in which
each datagram supplies its own address.

```text
              NW3 over TLS or QUIC                 Target traffic
+----------+                         +----------+                 +--------+
|  Vector  |------------------------>|  Portal  |<===============>| Target |
+----------+                         +----------+                 +--------+
```

The opening arrow shows which peer establishes the NW3 connection. Payload
travels in both directions after setup. Portal resolves names when the
selected outlet needs an IP endpoint. Target resolution and socket selection
are local to the outlet.

## Transports

Vector opens a TLS 1.3 connection over TCP for each Flow, or a QUIC connection
that can carry multiple Flows. Use QUIC version 1 for interoperability.
Both carriers require the negotiated ALPN `nw3` (bytes `6e 77 33`). The
client authenticates Portal using a trusted certificate chain and server name,
or by comparing the SHA-256 digest of Portal's DER-encoded leaf certificate
with a trusted pin. Both modes verify Portal's TLS handshake signature on a
certificate-authenticated handshake. Disable 0-RTT, including on resumption.
Use the regular TLS exporter.

Reject a connection if it fails to negotiate `nw3`. The selected carrier
determines the transport byte in AuthFrame and the framing after READY.

| Carrier | Flow ownership | TCP payload | UDP payload |
| --- | --- | --- | --- |
| TLS/TCP | One Flow per connection | TLS application bytes | Length-framed bodies on the TLS connection |
| QUIC | One Flow per client-initiated bidirectional stream | Bytes on the business stream | DATAGRAM frames on the same connection |

To carry UDP over QUIC, both peers advertise DATAGRAM receive support by
sending a nonzero `max_datagram_frame_size` in their transport parameters.
TCP Flows can use the QUIC connection without DATAGRAM support. NW3 assigns
no messages to unidirectional streams. The QUIC UDP control stream carries
setup and lifetime signals alongside unreliable DATAGRAM delivery.

The underlying transports and DATAGRAM extension are defined in [TLS 1.3
(RFC 9846)](https://www.rfc-editor.org/info/rfc9846), [QUIC
(RFC 9000)](https://www.rfc-editor.org/info/rfc9000), [QUIC TLS
(RFC 9001)](https://www.rfc-editor.org/rfc/rfc9001.html) and [QUIC DATAGRAM
(RFC 9221)](https://www.rfc-editor.org/info/rfc9221).

## Morph

Morph is an optional keyed transform below TLS or QUIC. Peers agree on its
enable setting out of band. When enabled, they also agree on the **Grade**
(Full or Core) and **Cipher** (AES-128-CTR or ChaCha20-IETF). The envelope
carries no settings or negotiation messages. When disabled, TLS and QUIC
run directly over TCP and UDP respectively. TLS and QUIC provide connection
confidentiality and integrity. The TCP Prelude authenticates bootstrap metadata.

Both Ciphers and both Grades use the same TCP and UDP envelopes. The peers
apply the selected Grade to the bytes of the inner carrier and the selected
Cipher to generate the corresponding keystream. The Prelude distribution
belongs to the sender and adds no input to Grade or Cipher selection.

### Morph keys

Derive the following 32-byte keys using the Shared Key from
[Authentication](#authentication).

```text
morph_root = HMAC-SHA256("nowhere/nw3/morph", SharedKey)
key(label) = HMAC-SHA256(morph_root, label || 0x01)
```

| Label | Use |
| --- | --- |
| `tcp c2s` | Client-to-server TLS masking |
| `tcp s2c` | Server-to-client TLS masking |
| `udp c2s` | Client-to-server QUIC masking |
| `udp s2c` | Server-to-client QUIC masking |
| `tcp prelude auth` | TCP Prelude tag |
| `tcp prelude mask` | TCP Prelude payload mask |

### Morph TCP Prelude

The client sends a 64-byte authenticated Prelude and a fresh 12-byte
cryptographically random Nonce, then the masked TLS stream. The server
starts at its first masked TLS byte and uses the same Nonce.

```text
Client to server
0                   64             76
+-------------------+--------------+----------------------+
| Prelude (64)      | Nonce (12)   | Masked TLS bytes ... |
+-------------------+--------------+----------------------+

Server to client
0
+----------------------+
| Masked TLS bytes ... |
+----------------------+
```

To encode the Prelude, generate 64 base bytes from a cryptographically secure
random source. Keep its first 32 bytes as prefix `P`. Pack bit 7 of each of
the last 32 bytes, in wire order, into a four-byte string `H`. The first
tail byte supplies bit 7 of `H[0]`, the second supplies bit 6, and so on.

The sender maintains an Identity and Counter sequence for its Morph TCP
attempts. Choose a fresh random 64-bit Identity when starting a new sequence.
Assign each attempt a unique, increasing Counter starting at 1, even for
concurrent attempts. Gaps are allowed. Once allocated, a Counter is consumed
even if the connection fails. Stop allocating before wrapping past `2^48 - 1`.
Encode the Identity as eight bytes `I` and the Counter as six bytes `C`.

```text
Prelude bytes
0                          32                         64
+--------------------------+--------------------------+
| Prefix P (32)            | Encoded tail (32)        |
+--------------------------+--------------------------+

Unmasked authentication payload
0                   8                 14                  28
+-------------------+-----------------+-------------------+
| Identity I (8)    | Counter C (6)   | Tag (14)          |
+-------------------+-----------------+-------------------+

Each tail byte
+----------+------------------------------+
| Bit 7    | Bits 6..0                    |
| Base bit | Next seven masked bits       |
+----------+------------------------------+
```

```text
N       = Nonce
Tag     = HMAC-SHA256(key("tcp prelude auth"), N || P || H || I || C)[0..14)
Mask    = HMAC-SHA256(key("tcp prelude mask"), N || P || H)[0..28)
Payload = (I || C || Tag) XOR Mask
```

Read the 224 bits of Payload in byte order, most significant bit first.
Write each successive group of seven bits into bits 6 through 0 of the
corresponding tail byte, first bit to bit 6. Preserve bit 7 of every tail
byte. Receivers reverse this packing, unmask the payload and compare the
14-byte Tag in constant time. The base byte distribution is a sender choice.

In the packing diagram, `h0` through `h31` are the high bits of the base
tail bytes in wire order. `m0` through `m223` are the bits of the XOR output
`Payload`, starting at the most significant bit. The high bits feed both
`H` and bit 7 of the on-wire tail bytes.

```text
Tail byte positions and bit sources
+-------------+-------------+---------------------+
| Wire byte   | Bit 7       | Bits 6 through 0    |
+-------------+-------------+---------------------+
| 32          | h0          | m0 through m6       |
| 33          | h1          | m7 through m13      |
| ...         | ...         | ...                 |
| 63          | h31         | m217 through m223   |
+-------------+-------------+---------------------+

Packed H (high bits, first bit at the left of each byte)
+---------------+---------------+---------------+----------------+
| h0 ... h7     | h8 ... h15    | h16 ... h23   | h24 ... h31    |
+---------------+---------------+---------------+----------------+
```

### TCP Prelude admission and replay

Portal verifies the Tag, rejects Counter zero and checks replay state before
parsing ClientHello. For a new Identity, the first accepted Counter may be
any value from 1 through `2^48 - 1`. For a retained Identity, accept a
Counter above its recorded maximum or an unseen Counter within its window.
For a window of width `W`, an older or equal Counter is within the window
when `highest - counter < W`. The highest Counter itself already has a mark,
so a repeat is rejected. Advancing the highest value discards marks that
fall outside the window. An unseen in-window Counter adds a mark without
moving the highest value.

After accepting the ClientHello, atomically recheck and commit the Counter
before any TLS response. Concurrent attempts using the same Identity and
Counter can commit only once while that Identity remains in the replay
state. An incomplete or malformed ClientHello leaves the Counter
uncommitted. A later TLS, ALPN or AuthFrame failure leaves the commit in place.

| Input or event | Server action |
| --- | --- |
| Incomplete Prelude or Nonce | End the attempt without a TLS response |
| Invalid Tag, zero Counter or failed replay precheck | Reject before parsing ClientHello |
| Incomplete or invalid ClientHello | Reject silently and leave replay state unchanged |
| Accepted ClientHello and successful replay commit | Continue the TLS handshake |
| Replay commit rejected | End the attempt without a TLS response |

```text
Vector                                                Portal
   |                                                     |
   |---- Prelude + Nonce ------------------------------->|
   |---- Masked ClientHello ---------------------------->|
   |  Verify Tag and precheck replay state               |
   |  Recover and parse ClientHello                      |
   |  Recheck and commit Counter                         |
   |<--- Masked TLS response ----------------------------|
   |<=== Remaining TLS handshake =======================>|
   |---- AuthFrame inside TLS -------------------------->|
   |                                                     |
```

Replay storage, retained identities, window size and admission time limits
are local policy. The Prelude Tag authenticates the bootstrap fields. TLS
authenticates the handshake transcript and protects application data. AuthFrame
binds Shared Key authentication to the completed carrier connection.

### Morph UDP envelope

Each new client UDP socket sends an independent 12-byte UDP Prelude to its
first QUIC destination before submitting its first Morph QUIC datagram. The
Prelude consists of random bytes chosen under the sender's policy, with no
Nonce or authentication fields. The client sends it once per socket and
proceeds without waiting for a response. The server sends no UDP Prelude.

Submit the Prelude from the same socket as the first QUIC datagram. A send
that has yet to succeed leaves the Prelude pending. After successful
submission, a retry of that QUIC datagram sends only its normal Morph envelope.
Loss or reordering can prevent Portal from seeing the Prelude first. Portal
processes valid Morph QUIC datagrams independently of Prelude arrival.

Every Morph QUIC datagram carries a 12-byte Nonce followed by one masked QUIC
UDP datagram. The sender generates a fresh, unpredictable Nonce independently
of the UDP Prelude. The receiver silently discards wire datagrams of at most
12 bytes and can process longer datagrams without seeing a Prelude. The
Nonce counts toward the path MTU. Apply the envelope per UDP datagram, even
when several datagrams share a send or receive operation.

QUIC packet coalescing inside one UDP datagram uses one Nonce and one
datagram-wide offset space. UDP segmentation offload uses a separate Nonce
for each resulting UDP datagram. The receiver recovers the original UDP
boundaries and removes each Nonce before passing the datagrams to QUIC.

```text
Client UDP Prelude          Morph QUIC datagram (either direction)
+---------------+           +------------+-------------------+
| Random (12)   |           | Nonce (12) | Masked QUIC bytes |
+---------------+           +------------+-------------------+
```

A batched send uses the following independent envelopes. Each logical
datagram has its own masking range and Nonce.

```text
Logical datagram A (two coalesced QUIC packets)
+----------------+----------------------------------------+
| Nonce A (12)   | QUIC packet 0 + packet 1 after Morph   |
+----------------+----------------------------------------+
                 ^ offset 0 for datagram A

Logical datagram B (one QUIC packet in the same socket batch)
+----------------+----------------------------------------+
| Nonce B (12)   | QUIC packet 2 after Morph              |
+----------------+----------------------------------------+
                 ^ offset 0 for datagram B
```

### Morph ciphers

At each selected byte offset, XOR the transport byte with the keystream byte
at that offset. Apply the same XOR to recover the clear byte. Keep independent
keystreams by direction. TCP offsets start at the first TLS byte in each
direction and continue across TLS records. UDP offsets start at the first QUIC
byte and reset on every datagram. Neither envelope advances the keystream.
A partial TCP write advances the offset by the number of bytes accepted.
If a read or write ends in the middle of a record, retain the position
and resume at the next byte. Advance past unmasked bytes in Core using
their full length. Neither record boundaries nor segmentation reset
the TCP position.

| Cipher | TLS/TCP | QUIC |
| --- | --- | --- |
| ChaCha20-IETF | 32-byte direction key, client Nonce, block counter starts at zero | 32-byte direction key, datagram Nonce, block counter starts at zero |
| AES-128-CTR | First 16 bytes of `HMAC-SHA256(direction_key, client_nonce)` as AES key and an initial 16-byte counter of all zeroes | First 16 bytes of the direction key as AES key and an initial counter consisting of the 12-byte Nonce followed by four zero bytes |

ChaCha20 uses 64-byte blocks and the 96-bit nonce layout from [RFC 8439](https://www.rfc-editor.org/info/rfc8439).
AES-128-CTR encrypts the 128-bit counter with AES and increments it as a
big-endian integer for each 16-byte block. Offset `p` uses block
`floor(p / block_size)` and byte `p % block_size` within that block.

For ChaCha20-IETF, the first byte uses byte zero of block zero. The initial
counter is zero in both directions and for both carriers. Cipher state and
length limits apply independently in each direction.

For AES-128-CTR, the block at offset `p` uses one of these counters. Interpret
`nonce96` as the unsigned big-endian integer represented by the 12 Nonce bytes.
Encode the resulting counter as exactly 16 big-endian bytes before applying AES.

```text
block_index = floor(p / 16)
tcp_counter = block_index
udp_counter = (nonce96 << 32) + block_index
```

Each TCP direction permits at most `2^38 - 64` TLS bytes with ChaCha20-IETF or
`2^48` with AES-128-CTR. This includes offsets of unmasked bytes. End the
stream on exhaustion before using any byte beyond the limit. Avoid Nonce
reuse under the same direction key and Cipher.

### Morph grades

Full masks every transport byte after the envelope. Core selects ranges as
specified below. Selection uses clear carrier bytes. Removing the mask
recovers the original byte sequence for TLS or QUIC.

#### Core over TLS/TCP

Core masks every five-byte TLS record header. A header consists
of one content-type byte, the two-byte `legacy_record_version` field and a
two-byte body length. Pass the body through if the type is 23, the version
field is `0x0303` and the length is at most 18,432. Otherwise mask the
entire declared body. Classify the clear header when sending and the
recovered header when receiving. The next header starts immediately after
the declared body, including when its length is zero.

| Record region | Condition | Treatment |
| --- | --- | --- |
| Header | All records | Mask 5 bytes |
| Body | Type 23, version `0x0303`, length at most 18,432 | Copy the declared bytes |
| Body | Any other header | Mask the declared bytes |

The next masked header uses the absolute offset after the preceding header
and body. In the diagram, `L` is the declared body length of the first
record in one direction.

```text
Core TCP with the first record body copied unchanged
0             5                       5 + L          10 + L
+-------------+-----------------------+--------------+---------------+
| Header 0    | Body 0 (L bytes)      | Header 1     | Body 1 ...    |
| Mask        | Copy                  | Mask         | See Header 1  |
+-------------+-----------------------+--------------+---------------+

Use keystream offsets [0..5) for Header 0.
Advance through [5..5+L) while copying Body 0.
Use keystream offsets [5+L..10+L) for Header 1.
```

#### Core over QUIC

Core classifies the entire QUIC UDP datagram by its clear first
byte and length `L`. Mask the entire datagram if bit 7 of the first byte is
set or `L <= 41`. Otherwise mask `[0..25)` and `[L-16..L)` at
their absolute offsets. For `L > 41`, the receiver recovers the first 25
bytes before choosing how to recover the rest. For coalesced QUIC packets
inside one UDP datagram, the first packet's first byte governs the whole
datagram.

```text
Core UDP when bit 7 is clear and L > 41
0                  25                         L-16             L
+------------------+--------------------------+----------------+
| Mask first 25    | Copy L - 41 bytes        | Mask last 16   |
+------------------+--------------------------+----------------+
```

Apply this logic uniformly to all QUIC UDP datagrams, including those
carrying Retry, Version Negotiation or Stateless Reset. The mask rule
depends only on the clear leading bit and length.

## Authentication

Provision the same Shared Key at both peers. The key is exactly 32 ASCII
characters from `0–9` and `a–f`. Generate keys by encoding 16 bytes from a
cryptographically secure random source in lowercase hexadecimal. Use the
32 ASCII bytes directly as KDF input.

```text
salt       = SHA256("nowhere/nw3/auth-root")
auth_root  = HMAC-SHA256(salt, SharedKey)
vector_key = HMAC-SHA256(auth_root, "vector-authentication" || 0x01)
exporter   = TLS-Exporter("EXPORTER-Nowhere-nw3-Auth", empty_context, 32)
transport  = 0x01 for TLS/TCP, 0x02 for QUIC
AuthFrame  = HMAC-SHA256(vector_key, transport || exporter)[0..16)
```

The exporter context is a zero-length byte string and the output is 32 bytes.
The transport discriminator is one byte. AuthFrame consists of exactly the
first 16 bytes of the HMAC output. Its boundary follows directly from the
fixed width and carries no separate tag length or role byte.

```text
0                         16
+-------------------------+
| AuthFrame tag (16)      |
+-------------------------+
```

Portal computes its expected tag independently and compares the complete tag
in constant time. A match authorizes the connection. Invalid or incomplete
authentication closes the connection without a SetupResult. Compute a fresh
AuthFrame using the exporter of each connection, including a resumed connection.
The carrier discriminator and exporter bind the tag to that carrier and
connection.

## Connection establishment

Authentication precedes Flow admission. Vector can send the first Request
immediately after AuthFrame. A Request begins with a kind byte and has the
carrier-independent layout in [Flow setup](#flow-setup).

| Carrier or path | Initial application bytes | Server response |
| --- | --- | --- |
| TLS/TCP | AuthFrame followed by Request on the connection | SetupResult on that connection |
| QUIC with a first Flow on stream 0 | AuthFrame followed by Request | SetupResult on stream 0 |
| QUIC authentication-only stream 0 | AuthFrame followed by FIN | FIN on stream 0 |
| Subsequent QUIC business stream | Request | SetupResult on that stream |

On TLS, AuthFrame is the first application data, followed by the sole Flow
Request. On QUIC, AuthFrame starts client bidirectional stream 0. Vector
may append its first Request to stream 0 or send FIN immediately after
AuthFrame. In the latter case, Portal finishes its side of stream 0 without
a SetupResult, and that stream creates no Flow or UDP route. Every subsequent
business stream starts with its own Request. Authentication is connection-wide
and has no separate acknowledgement. Discard DATAGRAMs received before
authentication and perform target setup only after authorization. Keep the
time and receive resources available to unauthenticated connections bounded.
Authentication deadlines, admission capacity and transport receive
windows are local policy.

On QUIC, Portal closes the connection if the initial stream it accepts for
authentication has an ID other than 0. Authentication on stream 0 gates
business requests on all streams. Any Flow on stream 0 uses the same setup and forwarding
rules as a Flow on a later stream. With Morph enabled, the carrier
handshake takes place inside the appropriate Morph envelope.

```text
Vector                                            Portal
   |                                                 |
   |---- Stream 0: AuthFrame + FIN ----------------->|
   |<--- Stream 0: FIN ------------------------------|
   |---- Stream 4: Request ------------------------->|
   |<--- Stream 4: SetupResult ----------------------|
   |<=== Flow data after READY =====================>|
   |                                                 |
```

TLS and a pipelined first QUIC Flow use the following message order.
On QUIC the Request and result are on stream 0.

```text
Vector                                            Portal
   |                                                 |
   |---- AuthFrame + Request ----------------------->|
   |<--- SetupResult --------------------------------|
   |<=== Flow data after READY =====================>|
   |                                                 |
```

## Flow setup

Every Request begins with a one-byte FlowStart. Bit 0 selects TCP (0) or
UDP (1). Bits 7 through 1 are reserved. Senders set them to zero and
receivers ignore them when decoding FlowStart.

```text
TCP Request = 00 || Address
UDP Request = 01

+------------------------------+---------------+
| Bits 7..1                    | Bit 0         |
| Send zero, ignore on receive | TCP 0 / UDP 1 |
+------------------------------+---------------+
```

The Address in a TCP Request is the target. A UDP Request ends with
FlowStart. Each subsequent UDP body carries its own Address.

### Address encoding

| Address type byte | Address field | Port field |
| --- | --- | --- |
| `01` | 4 raw IPv4 bytes | 2 bytes |
| `03` | 1 length byte followed by that many domain bytes | 2 bytes |
| `04` | 16 raw IPv6 bytes | 2 bytes |

A port is big-endian and nonzero. A domain contains 1–253 ASCII bytes in
DNS presentation form. Each dot-separated label contains 1–63 ASCII letters,
digits or hyphens, with no leading or trailing hyphen. Empty labels and a
trailing dot are invalid. Convert Unicode domain names to ASCII IDNA before
encoding. Encode IPv6 as address octets without a scope ID. The type byte
and its fields determine where the address ends.

```text
IPv4
+-------------+------------------------+------------+
| Type 01 (1) | Address (4)            | Port (2)   |
+-------------+------------------------+------------+

IPv6
+-------------+------------------------+------------+
| Type 04 (1) | Address (16)           | Port (2)   |
+-------------+------------------------+------------+

Domain
+-------------+------------+------------------------+------------+
| Type 03 (1) | Length (1) | Name (Length)          | Port (2)   |
+-------------+------------+------------------------+------------+
```

The domain length counts name bytes only. The full Address occupies 7
bytes for IPv4, 19 for IPv6 or `4 + Length` for a domain name. An unknown
type, invalid length, invalid label, zero port or missing bytes makes
the Address invalid. A bad Address in a Request fails that Flow. A bad
Address in an already framed UDP body drops that body.

### SetupResult

Portal returns one byte on the Request's TLS connection or QUIC stream.

| Byte | Meaning |
| --- | --- |
| `00` | READY. TCP target connected or UDP outlet available |
| `01` | INVALID_REQUEST. Missing, invalid or incomplete Request |
| `02` | FLOW_LIMIT. Flow admission capacity exhausted |
| `03` | DIAL_FAILED. Target or outlet setup failed |
| `04` | INTERNAL_ERROR. Local setup failure, including missing QUIC DATAGRAM support for UDP |

Keep the request direction open while waiting for the result. Both peers
wait for READY before sending Flow payload. A rejection, an unknown result
or a missing result ends setup for that Flow. Send at most one SetupResult.
After READY, end a failed Flow by closing or resetting its stream or dedicated
connection. A setup failure does not trigger a carrier switch.

```text
+----------------+     +-------------+     +----------------+
| Read Request   |---->| Admit Flow  |---->| Prepare outlet |
+----------------+     +-------------+     +----------------+
        | invalid             | full                 | failure
        v                     v                      v
 INVALID_REQUEST          FLOW_LIMIT            Reject Flow

        Prepare outlet ---- ready ----> READY ----> Forward payload
```

TCP setup prepares the single requested target connection. UDP setup
prepares an outlet for subsequent datagrams and establishes the QUIC
route when using that carrier. A request direction closed during setup
can end the attempt before it receives a result. If Portal emits an
error result, it terminates the Flow instead of entering forwarding.

## TCP forwarding

After READY, the two directions carry reliable TCP payload bytes without
application framing. A graceful write-side shutdown ends just that direction.
The peer delivers the remaining bytes and propagates the half-close while the
reverse direction may continue, subject to local time limits. A reset or
fatal transport error can end the whole Flow. On QUIC, an ordinary Flow
failure leaves unrelated streams active.

Flow framing ends at the Request and SetupResult. Within the active Flow,
the first byte after READY in the response direction is already target
payload. Reads and writes may split or combine payload at any byte boundary.
The forwarded TCP byte stream preserves byte order in each direction.

The sequence shows Vector closing its write direction first. Either peer
can initiate a half-close.

```text
Vector                                                          Portal
   |                                                               |
   |<--- SetupResult: READY ---------------------------------------|
   |---- TCP bytes (upload) -------------------------------------->|
   |---- Close upload write direction ---------------------------->|
   |<--- Remaining TCP bytes (download) ---------------------------|
   |<--- Close download write direction ---------------------------|
   |                         Flow complete                         |
   |                                                               |
```

## UDP forwarding

A UDP datagram body is `Address || Payload`. On upload the Address is the
destination. On download it is the source reported by the receiving outlet.
READY confirms an available outlet, with resolution and delivery performed
per destination as needed.

The complete addressed body is at most 65,535 bytes. A valid Address with
zero remaining bytes encodes an empty UDP payload. Drop a complete body with
an invalid or missing Address, an oversized datagram or a datagram whose
destination cannot be reached. These errors affect a single datagram.
Outlets can have smaller payload limits.

Each upload body is delivered independently to its own destination. A return
body supplies the sender address as reported by the outlet, including its port.
The receiver uses that encoded address for the returned datagram. It cannot
infer a fixed destination or reply source from the Flow Request. The
65,535-byte limit applies to the body and includes every address byte.

```text
UDP body       [ Address | Payload ]   N = total body length

TLS UoT        [ Length = N      ][ Complete body ]
QUIC DATA      [ DATA base word  ][ Complete body ]
QUIC FRAGMENT  [ Header, index 0 ][ Body slice 0  ]
               [ Header, index 1 ][ Body slice 1  ]
                 ...                ...
               [ Header, index k ][ Body slice k  ]

Each FRAGMENT is a separate DATAGRAM. Total len = N, k = Count - 1.
```

### UDP over TLS

UDP over TLS (UoT) repeats a two-byte big-endian length followed by exactly
that many body bytes in each direction. Length excludes the length field.
A zero length consumes an empty body, which is discarded because it has no
Address. EOF on a frame boundary ends the Flow. EOF inside the length or
body truncates the frame and ends the Flow.

```text
             One complete UoT frame                 Next frame
+------------------+--------------------------+------------------+-----
| Body length (2)  | Address + Payload        | Body length (2)  | ...
+------------------+--------------------------+------------------+-----
```

Parse the length first, then consume exactly that many bytes. TCP and TLS
read boundaries do not delimit frames. If a complete frame has an invalid
Address, discard that body and continue at the next length. A truncated
frame leaves no next boundary. Carry one UDP datagram per valid UoT frame.

### QUIC UDP control stream

The QUIC stream carries the Request and SetupResult. After READY keep both
stream directions open without further stream data. Unexpected stream data,
FIN, RESET_STREAM, STOP_SENDING, Flow idle expiry or connection loss ends
the UDP Flow. The associated DATAGRAM route and partial reassemblies expire
with it, independently of CLOSE delivery.

```text
Vector                                                   Portal
   |                                                        |
   |---- Control stream: UDP Request ---------------------->|
   |<--- Control stream: READY -----------------------------|
   |<=== QUIC DATAGRAM: DATA or FRAGMENT ==================>|
   |  Control stream stays open in both directions          |
   |  Either direction can signal end of Flow               |
   |                                                        |
```

Sending DATA, FRAGMENT or CLOSE requires a ready UDP route. Frame arrival
can race the reliable SetupResult or control stream termination. A receiver
drops frames for a route that it has yet to activate or has already closed.
It does not queue them for later activation.

Derive the Flow ID from the raw QUIC stream ID:

```text
flow_id = (quic_stream_id >> 2) + 1
```

Check that bit 1 is zero (bidirectional) and bit 0 is zero (client-initiated)
before deriving the ID. Compute using the full stream ID width and require
`1 <= flow_id <= 2^30 - 1` before narrowing it. The last usable raw ID is
`4294967288`. Stream 0 maps to ID 1 only when it carries a UDP Request.
Stream 4 maps to ID 2. Flow IDs are local to the connection.

```text
+--------------------------+------------------+--------------------+
| Bits 61..2               | Bit 1            | Bit 0              |
| Stream sequence          | 0 bidi / 1 uni   | 0 client / 1 server|
+--------------------------+------------------+--------------------+
```

A TCP stream has no UDP route. The stream sequence still advances
regardless of each business stream's Flow kind, so the available UDP
Flow IDs need not be consecutive.

## QUIC UDP frames

### Base word and layouts

Each QUIC DATAGRAM contains one NW3 UDP frame. Its first four bytes form a
big-endian word with frame type in bits 31–30 and the nonzero Flow ID in bits
29–0. Drop frames with a short header, zero Flow ID or unknown type. Discard
all frames for unknown or not-yet-ready routes without creating state for
those routes.

```text
+--------------------------+----------------------+
| Frame type (bits 31..30) | Flow ID (bits 29..0) |
+--------------------------+----------------------+
```

| Type | Frame | Bytes after the base word |
| --- | --- | --- |
| 0 | DATA | Complete addressed body |
| 1 | FRAGMENT | Eight-byte fragment header, then a nonempty body slice |
| 2 | CLOSE | None |
| 3 | Invalid | Discard the frame |

A valid CLOSE requests termination of the identified UDP Flow. It is an
optional signal. Drop a CLOSE frame with bytes after the base word. A sender
can end the Flow using its control stream alone.

```text
DATA
+---------------+----------------------------+
| Base word (4) | Complete addressed body    |
+---------------+----------------------------+

CLOSE
+---------------+
| Base word (4) |
+---------------+
```

DATA requires a complete valid Address at the start of its body. A DATA
frame containing only its base word therefore delivers no datagram.

### Fragmentation and reassembly

Use DATA when the base word and complete body fit the current QUIC DATAGRAM
data limit. Otherwise split the body into 2–255 nonempty slices. Drop a
datagram that cannot fit within those limits.

The DATAGRAM data limit is the maximum number of bytes available in the
QUIC Datagram Data field for the current send. Calculate it within the
peer's advertised frame limit and the current QUIC packet size limit,
allowing for QUIC framing and packet overhead. With Morph enabled, account
for the 12-byte Nonce in the outer UDP datagram's size.

```text
FRAGMENT header (12 bytes)
+---------------+---------------+----------+----------+--------------+
| Base word (4) | Packet ID (4) | Index(1) | Count(1) | Total len(2) |
+---------------+---------------+----------+----------+--------------+
```

| Byte offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | Base word with type 1 and the Flow ID |
| 4 | 4 | Nonzero Packet ID |
| 8 | 1 | Zero-based fragment index |
| 9 | 1 | Fragment count, 2–255 |
| 10 | 2 | Total length of the addressed body |
| 12 | Remaining bytes | Nonempty fragment slice |

Packet ID is nonzero and distinguishes concurrent fragmented datagrams for
the same Flow and direction. Index starts at zero and is less than Count.
Total len is the length of the complete addressed body. It must be at least
Count, and each slice must leave at least one byte for each other slice.

The available DATA body size is the QUIC DATAGRAM data limit minus 4 bytes.
The available fragment slice size is that limit minus 12 bytes. Drop a
body requiring fragmentation if the resulting slice capacity is zero or
negative, or if the body requires more than 255 fragments.

Each fragment is a consecutive byte slice of `Address || Payload`. The
boundary between Address and Payload can fall anywhere in the slice
sequence. If a size change causes the sender to start a new fragmentation
attempt, use a different Packet ID to keep it separate from in-flight slices.

Reassemble by connection, Flow ID and Packet ID. Slices can arrive out of
order. Count and Total len must agree across slices. Ignore identical
duplicates during assembly and discard the partial datagram on conflicting
metadata or differing contents at the same index. Discard the assembly if
the retained slices exceed Total len. Once every index is present, concatenate
the slices in index order and require exactly Total len bytes before parsing
the Address. Identical duplicates add neither bytes nor a new index.

```text
Partial assembly after each arrival
+---------------+------------+------------+------------+--------------------+
| Arrival       | Index 0    | Index 1    | Index 2    | Receiver action    |
+---------------+------------+------------+------------+--------------------+
| Slice 2       | --         | --         | Slice 2    | Wait               |
| Slice 0       | Slice 0    | --         | Slice 2    | Wait               |
| Slice 1       | Slice 0    | Slice 1    | Slice 2    | Check total length |
+---------------+------------+------------+------------+--------------------+

On completion
  Join [ Slice 0 ][ Slice 1 ][ Slice 2 ]
    -> Check total length -> Parse Address -> Deliver UDP payload
```

In this sequence, all slices share a Flow ID and Packet ID. The receiver
advances to delivery once the slots are full and the body validates.

Keep partial reassemblies subject to a bounded lifetime and a bounded
reservation for the declared body. Release queued datagrams and partial
assemblies when their Flow ends. Discard incomplete state on expiry.
Bound the number and total bytes of pending datagrams and partial
assemblies so that datagram pressure on one Flow cannot block unrelated
Flows. Queue capacities, timeouts and eviction order are local policy.

## Connection lifecycle

Authenticate each connection before accepting any Flow. Close the connection
on failed authentication or a business stream direction violation. Connection
loss ends all its Flows. Reconnecting starts a new connection and new Flows.

When QUIC business stream IDs exceed the Flow ID range, stop admitting new
Flows on that connection, allow a bounded drain, and close it. Vector can
open a fresh connection with a fresh ID space. Handshake, idle and drain
limits are local policy. NW3 uses no application heartbeat or dedicated
exhaustion frame.

| Condition | Effect |
| --- | --- |
| Missing or invalid ALPN, invalid AuthFrame | End the connection |
| Business stream initiated in the wrong direction | End the connection |
| Invalid Request or rejected SetupResult | End setup for the affected Flow |
| Invalid UDP body or QUIC UDP frame | Drop the affected datagram or frame |
| Conflicting fragments | Drop the partial assembly |
| Truncated UoT frame or closed UDP control stream | End the affected UDP Flow |
| Transport connection loss | End all Flows on that connection |

QUIC Stream and Connection close reasons are diagnostic. NW3 defines no
portable application error code in those fields. Use SetupResult for
setup outcomes and carrier shutdown for lifetime signals.
