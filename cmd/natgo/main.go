// natgo classifies the NAT between this host and the internet - see README.md
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"

	"github.com/woopsn/natgo/internal/stun"
)

func main() {
	network := flag.String(
		"network", "udp", "transport mode (udp or tcp)",
	)

	serverOpts := flag.String(
		"servers", "", "comma-separated STUN servers",
	)

	flag.Parse()

	if *serverOpts == "" && *network == "tcp" {
		*serverOpts = "stun.nextcloud.com:443,stun.signalwire.com:3478"
	} else if *serverOpts == "" && *network == "udp" {
		*serverOpts = "stun.l.google.com:19302,stun.cloudflare.com:53,stun.cloudflare.com:3478"
	}

	servers := strings.Split(*serverOpts, ",")

	var client stun.Client
	switch *network {
	case "tcp":
		client = stun.NewTCPClient()
	case "udp":
		client = stun.NewUDPClient()
	default:
		log.Fatalf("stun: unknown network %s", *network)
	}
	defer client.Close()

	var err error
	var addrs []netip.AddrPort

	for _, s := range servers {
		switch *network {
		case "tcp":
			var taddr *net.TCPAddr
			taddr, err = net.ResolveTCPAddr("tcp", s)
			if err != nil {
				log.Fatalf("stun: failed to resolve tcp address: %v", err)
			}

			addrs = append(addrs, taddr.AddrPort())

		case "udp":
			var uaddr *net.UDPAddr
			uaddr, err = net.ResolveUDPAddr("udp4", s)
			if err != nil {
				log.Fatalf("stun: failed to resolve udp address: %v", err)
			}

			addrs = append(addrs, uaddr.AddrPort())
		}
	}

	var probe map[netip.AddrPort]netip.AddrPort
	probe, err = stun.Probe(client, addrs)
	if err != nil {
		log.Fatalf("stun: fatal error (%v)", err)
	}

	for i, server := range addrs {
		fmt.Printf("%-30v %-36v %v\n", servers[i], server, probe[server])
	}

	mapping, err := stun.ClassifyProbe(probe)
	if err != nil {
		log.Fatalf("stun: fatal error (%v)", err)
	}

	switch mapping {
	case stun.EIMapping:
		fmt.Printf("mapping: endpoint-independent\n")
	case stun.ADMapping:
		fmt.Printf("mapping: address-dependent\n")
	case stun.APDMapping:
		fmt.Printf("mapping: address-port-dependent\n")
	default:
		fmt.Printf("mapping: unknown\n")
	}
}
