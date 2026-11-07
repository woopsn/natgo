package stun

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
)

func CheckBinding(network string, servers string) {
	var client Client

	switch network {
	case "tcp":
		c := NewTCPClient()
		client = &c
	case "udp":
		c := NewUDPClient()
		client = &c
	}

	for _, s := range strings.Split(servers, ",") {
		var addr netip.AddrPort
		var err error

		switch network {
		case "tcp":
			taddr, err := net.ResolveTCPAddr("tcp", s)
			if err != nil {
				log.Fatalf("natgo: failed to resolve tcp address: %v", err)
			}

			addr = taddr.AddrPort()
		case "udp":
			uaddr, err := net.ResolveUDPAddr("udp4", s)
			if err != nil {
				log.Fatalf("natgo: failed to resolve udp address: %v", err)
			}

			addr = uaddr.AddrPort()
		}

		err = client.Open(addr)
		if err != nil {
			log.Fatalf("netgo: failed to open client: %v", err)
		}

		message := NewBindingRequest()
		message.Peer = addr

		response, err := client.SendMessageAndReceive(message)

		if err != nil {
			client.Close()
			log.Fatalf("natgo: transaction failed: %v", err)
		}

		mapped, err := response.GetMappedAddress()
		if err != nil {
			client.Close()
			log.Fatalf("natgo: error reading mapped address: %v", err)
		}

		fmt.Printf("%-30s %v\n", s, mapped)
	}

	client.Close()
}
