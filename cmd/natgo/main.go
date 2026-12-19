// Natgo classifies the NAT between this host and the internet. See README.md.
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
	log.SetFlags(0)
	log.SetPrefix("natgo: ")

	network := flag.String(
		"network", "udp", "transport mode (udp or tcp)",
	)

	serverOpts := flag.String(
		"servers", "", "comma-separated STUN servers",
	)

	flag.Parse()

	if *serverOpts == "" {
		switch *network {
		case "tcp":
			*serverOpts = "stun.nextcloud.com:443,stun.signalwire.com:3478"
		case "udp":
			*serverOpts = "stun.l.google.com:19302,stun.cloudflare.com:53,stun.cloudflare.com:3478"
		}
	}

	servers := strings.Split(*serverOpts, ",")

	var client stun.Client
	switch *network {
	case "tcp":
		client = stun.NewTCPClient()
	case "udp":
		client = stun.NewUDPClient()
	default:
		log.Fatalf("unknown network %q", *network)
	}
	defer client.Close()

	var addrs []netip.AddrPort

	for _, s := range servers {
		switch *network {
		case "tcp":
			taddr, err := net.ResolveTCPAddr("tcp", s)
			if err != nil {
				log.Fatalf("resolve tcp address: %v", err)
			}

			addrs = append(addrs, taddr.AddrPort())

		case "udp":
			uaddr, err := net.ResolveUDPAddr("udp4", s)
			if err != nil {
				log.Fatalf("resolve udp address: %v", err)
			}

			addrs = append(addrs, uaddr.AddrPort())
		}
	}

	probe, err := stun.Probe(client, addrs)
	if err != nil {
		log.Fatalf("probe: %v", err)
	}

	for i, server := range addrs {
		fmt.Printf("%-30v %-36v %v\n", servers[i], server, probe[server])
	}

	mapping, err := stun.ClassifyProbe(probe)
	if err != nil {
		log.Fatalf("classify: %v", err)
	}

	fmt.Println("mapping:", mapping)
}
