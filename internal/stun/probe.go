package stun

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
)

// Mapping is a NAT's mapping behavior, as defined in RFC 4787 §4.1.
type Mapping int

// Mapping behaviors.
const (
	UnknownMapping Mapping = iota // too few servers to tell
	EIMapping                     // Endpoint-Independent Mapping
	ADMapping                     // Address-Dependent Mapping
	APDMapping                    // Address and Port-Dependent Mapping
)

// String returns a lowercase name for m, such as "endpoint-independent".
func (m Mapping) String() string {
	switch m {
	case EIMapping:
		return "endpoint-independent"
	case ADMapping:
		return "address-dependent"
	case APDMapping:
		return "address-port-dependent"
	default:
		return "unknown"
	}
}

// Probe gets a binding from each server in turn and returns the mapped
// address each one reported, keyed by server.
func Probe(client Client, servers []netip.AddrPort) (map[netip.AddrPort]netip.AddrPort, error) {
	probe := make(map[netip.AddrPort]netip.AddrPort)

	for _, addr := range servers {
		binding, err := GetBinding(client, addr)
		if err != nil {
			return nil, err
		}

		probe[addr] = binding.Mapped
	}

	return probe, nil
}

// ClassifyProbe infers the NAT's mapping behavior from the result of Probe.
// It returns an error for fewer than two servers, and UnknownMapping when the
// servers cannot tell the behaviors apart.
func ClassifyProbe(probe map[netip.AddrPort]netip.AddrPort) (Mapping, error) {
	if len(probe) < 2 {
		return UnknownMapping, errors.New("stun: need at least two servers to classify")
	}

	probeByServerIP := make(map[netip.Addr][]netip.AddrPort)
	for s, address := range probe {
		probeByServerIP[s.Addr()] = append(probeByServerIP[s.Addr()], address)
	}

	multiPort := false
	multiIP := len(probeByServerIP) > 1
	for _, addresses := range probeByServerIP {
		if len(addresses) > 1 {
			// repeat server IP => distinct server ports
			multiPort = true

			addr0 := addresses[0]
			for _, addr := range addresses {
				if addr != addr0 {
					// => mapped address depends on ip/port
					return APDMapping, nil
				}
			}
		}
	}

	addr0 := slices.Collect(maps.Values(probe))[0]
	for _, addr := range probe {
		if addr == addr0 {
			continue
		}
		if multiPort {
			// => mapped address depends on server ip, but (per above) not port
			return ADMapping, nil
		}
		return UnknownMapping, nil
	}

	if multiIP {
		// all mappings are the same => endpoint-independent
		return EIMapping, nil
	}

	return UnknownMapping, nil
}
