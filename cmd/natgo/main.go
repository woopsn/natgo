// natgo classifies the NAT between this host and the internet - see README.md
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"

	"natgo/internal/stun"
)

func main() {
	network := flag.String(
		"network", "udp", "check transport mode (udp or tcp)",
	)

	check := flag.String(
		"check", "binding", "check to run",
	)

	serverOpts := flag.String(
		"servers", "", "comma-separated STUN servers",
	)

	flag.Parse()

	if *serverOpts == "" && *network == "tcp" {
		*serverOpts = "stun.nextcloud.com:443,stun.signalwire.com:3478"
	} else if *serverOpts == "" && *network == "udp" {
		*serverOpts = "stun.l.google.com:19302,stun.cloudflare.com:3478"
	}

	servers := strings.Split(*serverOpts, ",")

	var client stun.Client

	switch *network {
	case "tcp":
		client = stun.NewTCPClient()
	case "udp":
		client = stun.NewUDPClient()
	default:
		log.Fatalf("stun: unknown network %s", network)
	}

	var err error
	var addrs []netip.AddrPort

	for _, s := range servers {
		switch *network {
		case "tcp":
			var taddr *net.TCPAddr
			taddr, err = net.ResolveTCPAddr("tcp", s)
			if err != nil {
				log.Fatalf("stun: failed to resolve tcp address: %w", err)
			}

			addrs = append(addrs, taddr.AddrPort())

		case "udp":
			var uaddr *net.UDPAddr
			uaddr, err = net.ResolveUDPAddr("udp4", s)
			if err != nil {
				log.Fatalf("stun: failed to resolve udp address: %w", err)
			}

			addrs = append(addrs, uaddr.AddrPort())
		}
	}

	switch *check {
	case "binding":
		var bindings []netip.AddrPort
		bindings, err = stun.BindingCheck(client, addrs)
		if err != nil {
			break
		}

		for i, binding := range bindings {
			fmt.Printf("%-30v %v\n", servers[i], binding)
		}

	default:
		log.Fatalf("unsupported check %s", *check)
	}

	if err != nil {
		log.Fatal(err)
	}
}
