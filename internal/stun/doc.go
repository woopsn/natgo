// Package stun is a minimal STUN client (RFC 5389 / RFC 5780): Binding
// requests, XOR-MAPPED-ADDRESS, OTHER-ADDRESS and CHANGE-REQUEST.
//
// RFC 8489 notes:
//   - https://www.rfc-editor.org/info/rfc8489/
//
// STUN supports two transactions
//
//   - request/response between Client and Server
//   - one way "indication" transaction sent from either Agent
//
//
// STUN messages consist of
//   [header]
//   - method
//     = Binding, probe or keep alive the ip:port allocation of one or more NATs
//   - class
//     = Request, Success Response, Error Response, Indication
//   - transaction ID
//     = randomly generated 96-bit value
//
//   [... attributes]
//   - type
//   - length
//   - value
//
//
// STUN server response attributes for Binding probe
//   - XOR-MAPPED-ADRESS
//     = reflexive transport address, ip:port of the outermost NAT
//     (xor with magic cookie prevents NAT/ALGs from corrupting the value)
//
//
// STUN mechanisms (optional)
//   - DNS discovery
//   - fingerprint attribute
//   - authentication (username, password, message-integrity value)
//
//
// Message structure (big endian/network byte order)
//   [header]
//   - 2-bit `00` (protocol identifier)
//   - 14-bit message type (interleaved method + class)
//     = M11 M10 M9 M8 M7 C1 M6 M5 M4 C0 M3 M2 M1 M0
//   - 16-bit message length
//     = size of the message in bytes, not including header
//   - 32-bit magic cookie
//     = 0x2112A442
//   - 96-bit transaction ID
//     = MUST be uniformly and randomly chosen from the interval 0 .. 2**96-1
//
//   Binding requests have class=0b00 (request), method=0b00000 000 0001
//   Binding responses have class=0b10 (success response), method=0b00000 000 0001
//
//  Requests
//    - the Binding method with no authentication does not require attributes
//    - requests should include the SOFTWARE attribute however
//    - requests over UDP should be less than the path MTU when known,
//     or smaller than smaller 576 (IPv4) / 1280 (IPv6) bytes
//    - clients should limit themselves to 10 outstanding requests
//    - UDP retransmission should begin at >= 500ms and then use interval doubling
//     (Karn's algorithm for the initial retransmission timeout is recommended)
//    - when Rc transmissions have been sent, the client should consider the
//     transaction to have failed if no reply is received within Rm*RTO
//     (Rc ~> 7, Rm ~> 16)
//    - no retransmission over TCP, but if the client receives no response within
//     Ti seconds it should consider the request to have timed out
//     (Ti ~> 39.5)
//    - TCP connections remain open for as long as the client requires the
//     reflexive transport address learned during that session
//
//    - (TLS-over-TCP and DTLS-over-UDP will not be supported by this module)
//
//
// Attributes
//   Comprehension-required range (0x0000-0x7FFF):
//     - 0x0000: Reserved
//     - 0x0001: MAPPED-ADDRESS
//     - 0x0002: Reserved; was RESPONSE-ADDRESS prior to [RFC5389]
//     - 0x0003: Reserved; was CHANGE-REQUEST prior to [RFC5389]
//     - 0x0004: Reserved; was SOURCE-ADDRESS prior to [RFC5389]
//     - 0x0005: Reserved; was CHANGED-ADDRESS prior to [RFC5389]
//     - 0x0006: USERNAME
//     - 0x0007: Reserved; was PASSWORD prior to [RFC5389]
//     - 0x0008: MESSAGE-INTEGRITY
//     - 0x0009: ERROR-CODE
//     - 0x000A: UNKNOWN-ATTRIBUTES
//     - 0x000B: Reserved; was REFLECTED-FROM prior to [RFC5389]
//     - 0x0014: REALM
//     - 0x0015: NONCE
//     - 0x0020: XOR-MAPPED-ADDRESS
//
//     - 0x001C: MESSAGE-INTEGRITY-SHA256
//     - 0x001D: PASSWORD-ALGORITHM
//     - 0x001E: USERHASH
//
//   Comprehension-optional range (0x8000-0xFFFF)
//     - 0x8022: SOFTWARE
//     - 0x8023: ALTERNATE-SERVER
//     - 0x8028: FINGERPRINT
//
//     - 0x8002: PASSWORD-ALGORITHMS
//     - 0x8003: ALTERNATE-DOMAIN
package stun
