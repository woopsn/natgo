// natgo classifies the NAT between this host and the internet - see README.md
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
)

import (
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
			os.Exit(1)
		}

		client := stun.NewUDPClient()
		client.Server = addr.AddrPort()
		client.Open()

		message := stun.NewBindingRequest()
		err = client.SendMessage(message)
		if err != nil {
			log.Fatalf("natgo: error sending binding request: %v", err)
			os.Exit(1)
		}

		response, err := client.GetMessage()
		if err != nil {
			log.Fatalf("natgo: error receiving message: %v", err)
			os.Exit(1)
		}

		if response.TransactionID != message.TransactionID {
			// ignore
		}

		mapped, err := response.GetMappedAddress()
		if err != nil {
			log.Fatalf("natgo: error reading mapped address: %v", err)
			os.Exit(1)
		}

		fmt.Printf("%s: %v\n", s, mapped)
	}
}
