package stun

import (
	"fmt"
	"net"
	"net/netip"
)

func CheckBinding(network string, servers []string) ([]netip.AddrPort, error) {
	var client Client

	switch network {
	case "tcp":
		client = NewTCPClient()
	case "udp":
		client = NewUDPClient()
	default:
		return nil, fmt.Errorf("stun: unknown network %s", network)
	}

	defer client.Close()

	var bindings []netip.AddrPort

	for _, s := range servers {
		var addr netip.AddrPort
		var err error

		switch network {
		case "tcp":
			var taddr *net.TCPAddr
			taddr, err = net.ResolveTCPAddr("tcp", s)
			if err != nil {
				return nil, fmt.Errorf("stun: failed to resolve tcp address: %w", err)
			}

			addr = taddr.AddrPort()
		case "udp":
			var uaddr *net.UDPAddr
			uaddr, err = net.ResolveUDPAddr("udp4", s)
			if err != nil {
				return nil, fmt.Errorf("stun: failed to resolve udp address: %w", err)
			}

			addr = uaddr.AddrPort()
		}

		if err = client.Open(addr); err != nil {
			return nil, err
		}

		message := NewBindingRequest()
		message.Peer = addr

		response, err := client.SendMessageAndReceive(message)
		if err != nil {
			return nil, err
		}

		mapped, err := response.MappedAddress()
		if err != nil {
			return nil, err
		}

		bindings = append(bindings, mapped)
	}

	return bindings, nil
}
