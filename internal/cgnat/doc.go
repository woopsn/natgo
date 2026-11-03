// Package cgnat looks for carrier-grade NAT: addresses in 100.64.0.0/10 on
// local interfaces or nearby hops, and a mismatch between the router's WAN
// address and the public address STUN reports.
package cgnat
