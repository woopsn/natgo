// natgo classifies the NAT between this host and the internet - see README.md
package main

import (
	"flag"
	"log"

	"natgo/internal/stun"
)

func main() {
	network := flag.String(
		"network", "udp", "check transport mode (udp or tcp)",
	)

	check := flag.String(
		"check", "binding", "check to run",
	)

	servers := flag.String(
		"servers", "", "comma-separated STUN servers",
	)

	flag.Parse()

	if *servers == "" && *network == "tcp" {
		*servers = "stun.nextcloud.com:443,stun.signalwire.com:3478"
	} else if *servers == "" && *network == "udp" {
		*servers = "stun.l.google.com:19302,stun.cloudflare.com:3478"
	}

	var err error

	switch *check {
	case "binding":
		err = stun.CheckBinding(*network, *servers)

	default:
		log.Fatalf("unsupported check %s", *check)
	}

	if err != nil {
		log.Fatalf("%v", err)
	}
}
