// natgo classifies the NAT between this host and the internet - see README.md
package main

import (
	"flag"
	"log"

	"natgo/internal/stun"
)

func main() {
	servers := flag.String(
		"servers", "stun.l.google.com:19302,stun.cloudflare.com:3478",
		"comma-separated STUN servers",
	)

	check := flag.String(
		"check", "binding", "check to run",
	)

	flag.Parse()

	switch *check {
	case "binding":
		stun.CheckBinding(*servers)

	default:
		log.Fatalf("unsupported check %s", *check)
	}
}
