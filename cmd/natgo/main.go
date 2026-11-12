// natgo classifies the NAT between this host and the internet - see README.md
package main

import (
	"flag"
	"fmt"
	"log"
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

	var err error

	switch *check {
	case "binding":
		var bindings []netip.AddrPort
		bindings, err = stun.CheckBinding(*network, servers)
		if err != nil {
			break
		}

		for i, binding := range bindings {
			fmt.Printf("%-30s %v\n", servers[i], binding)
		}

	default:
		log.Fatalf("unsupported check %s", *check)
	}

	if err != nil {
		log.Fatal(err)
	}
}
