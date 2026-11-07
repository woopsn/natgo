package stun

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

func CheckBinding(network string, servers string) error {
	var client Client

	switch network {
	case "tcp":
		client = NewTCPClient()
	case "udp":
		client = NewUDPClient()
	default:
		return fmt.Errorf("stun: unknown network %s", network)
	}

	defer client.Close()

	for _, s := range strings.Split(servers, ",") {
		var addr netip.AddrPort
		var err error

		switch network {
		case "tcp":
			var taddr *net.TCPAddr
			taddr, err = net.ResolveTCPAddr("tcp", s)
			if err != nil {
				return fmt.Errorf("stun: failed to resolve tcp address: %w", err)
			}

			addr = taddr.AddrPort()
		case "udp":
			var uaddr *net.UDPAddr
			uaddr, err = net.ResolveUDPAddr("udp4", s)
			if err != nil {
				return fmt.Errorf("stun: failed to resolve udp address: %w", err)
			}

			addr = uaddr.AddrPort()
		}

		if err = client.Open(addr); err != nil {
			return err
		}

		message := NewBindingRequest()
		message.Peer = addr

		response, err := client.SendMessageAndReceive(message)
		if err != nil {
			return err
		}

		mapped, err := response.MappedAddress()
		if err != nil {
			return err
		}

		fmt.Printf("%-30s %v\n", s, mapped)
	}

	return nil
}
