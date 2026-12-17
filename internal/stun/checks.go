package stun

import (
	"errors"
	"net/netip"
)

type Mapping int

// RFC 4787 4.1
const (
	UnknownMapping Mapping = iota // too few servers to tell
	EIMapping                     // Endpoint-Independent Mapping
	ADMapping                     // Address-Dependent Mapping
	APDMapping                    // Address and Port-Dependent Mapping
)

// Map from server to mapped address
type Probe map[netip.AddrPort]netip.AddrPort

func BindingCheck(client Client, servers []netip.AddrPort) (Probe, error) {
	var probe Probe = make(Probe)

	for _, addr := range servers {
		binding, err := GetBinding(client, addr)
		if err != nil {
			return Probe{}, err
		}

		probe[addr] = binding.Mapped
	}

	return probe, nil
}

func ProbeCheck(client Client, servers []netip.AddrPort) (Probe, Mapping, error) {
	if len(servers) < 2 {
		return Probe{}, UnknownMapping, errors.New("stun: probe error (not enough servers)")
	}

	probe, err := BindingCheck(client, servers)
	if err != nil {
		return Probe{}, UnknownMapping, err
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
					return probe, APDMapping, nil
				}
			}
		}
	}

	addr0 := probe[servers[0]]
	for _, addr := range probe {
		if addr != addr0 && multiPort {
			// => mapped address depends on server ip, but (per above) not port
			return probe, ADMapping, nil
		} else if addr != addr0 {
			return probe, UnknownMapping, nil
		}
	}

	if multiIP {
		// all mappings are the same => endpoint-independent
		return probe, EIMapping, nil
	}

	return probe, UnknownMapping, nil
}
