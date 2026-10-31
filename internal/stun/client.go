package stun

import (
	"fmt"
	"net"
	"net/netip"
	"time"
)

type UDPClient struct {
	Server netip.AddrPort
}

func (client *UDPClient) SendMessage(message Message) (Message, error) {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(client.Server))
	if err != nil {
		return Message{}, fmt.Errorf("stun: dial: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := conn.Write(message.Encode()); err != nil {
		return Message{}, fmt.Errorf("stun: write: %w", err)
	}

	buf := make([]byte, 1500)

	// TODO implement back off schedule
	n, err := conn.Read(buf)
	if err != nil {
		return Message{}, fmt.Errorf("stun: read: %w", err)
	}

	resp, err := Decode(buf[:n])
	if err != nil {
		return Message{}, err
	}

	if resp.TransactionID != message.TransactionID {
		return Message{}, fmt.Errorf("stun: transaction ID = % x, want % x",
			resp.TransactionID, message.TransactionID)
	}

	return resp, nil
}
