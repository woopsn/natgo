package stun

import (
	"fmt"
	"log"
	"net"
	"strings"
)

func CheckBinding(servers string) {
	client := NewUDPClient()
	client.Open()

	for _, s := range strings.Split(servers, ",") {
		addr, err := net.ResolveUDPAddr("udp4", s)
		if err != nil {
			log.Fatalf("natgo: error resolving udp address: %v", err)
		}

		server := addr.AddrPort()

		if err != nil {
			log.Fatalf("natgo: failed to open udp client: %v", err)
		}

		message := NewBindingRequest()
		response, _, err := client.SendMessageAndReceive(server, message)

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
