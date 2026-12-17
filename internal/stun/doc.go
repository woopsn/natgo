// Package stun is a minimal STUN client (RFC 8489) over UDP and TCP. It sends
// Binding requests, reads the XOR-MAPPED-ADDRESS from the response, and probes
// several servers to classify NAT mapping behavior (RFC 4787).
package stun
