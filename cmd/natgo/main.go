// natgo classifies the NAT between this host and the internet - see README.md
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"

	"natgo/internal/stun"
)

func main() {
	servers := flag.String(
		"servers", "stun.l.google.com:19302,stun.cloudflare.com:3478",
		"comma-separated STUN servers",
	)
	flag.Parse()

	for _, s := range strings.Split(*servers, ",") {
		addr, err := net.ResolveUDPAddr("udp4", s)
		if err != nil {
			log.Fatalf("natgo: error resolving udp address: %v", err)
		}

		client := stun.NewUDPClient()
		client.Server = addr.AddrPort()

		err = client.Open()
		if err != nil {
			log.Fatalf("natgo: failed to open udp client: %v", err)
		}

		message := stun.NewBindingRequest()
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

		fmt.Printf("%s: %v\n", s, mapped)
		client.Close()
	}
}
