// Package probe runs the NAT behaviour tests built on package stun:
//
//   - mapping: is the external ip:port the same for different destinations?
//     (endpoint-independent / address-dependent / address+port-dependent)
//   - filtering: which unsolicited inbound packets get through?
//     (endpoint-independent / address-dependent / address+port-dependent)
//   - ports: is the internal port preserved, and how do new mappings
//     allocate ports (preserved / sequential / random)?
package probe
