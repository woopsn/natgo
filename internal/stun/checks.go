package stun

import (
	"net/netip"
)

func BindingCheck(client Client, servers []netip.AddrPort) ([]netip.AddrPort, error) {
	defer client.Close()

	var bindings []netip.AddrPort

	for _, addr := range servers {
		binding, err := GetBinding(client, addr)
		if err != nil {
			return nil, err
		}

		bindings = append(bindings, binding.Mapped)
	}

	return bindings, nil
}
