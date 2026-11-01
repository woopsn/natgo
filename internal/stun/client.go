package stun

import (
	"fmt"
	"net"
	"net/netip"
	"time"
)

type UDPClient struct {
	Server     netip.AddrPort
	Connection net.Conn
}

func NewUDPClient() UDPClient {
	return UDPClient{}
}

func (client *UDPClient) Open() error {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(client.Server))
	if err != nil {
		return fmt.Errorf("stun: dial: %w", err)
	}
	conn.SetDeadline(time.Now().Add(2 * time.Second))

	client.Connection = conn
	return nil
}

func (client *UDPClient) Close() {
	client.Connection.Close()
}

func (client *UDPClient) SendMessage(message Message) error {
	if client.Connection == nil {
		return fmt.Errorf("stun: client must open connection")
	}

	if _, err := client.Connection.Write(message.Encode()); err != nil {
		return fmt.Errorf("stun: write: %w", err)
	}

	return nil
}

func (client *UDPClient) GetMessage() (Message, error) {
	if client.Connection == nil {
		return Message{}, fmt.Errorf("stun: client must open connection")
	}

	buf := make([]byte, 1500)

	// TODO implement back off schedule
	n, err := client.Connection.Read(buf)
	if err != nil {
		return Message{}, fmt.Errorf("stun: read: %w", err)
	}

	resp, err := Decode(buf[:n])
	if err != nil {
		return Message{}, err
	}

	return resp, nil
}

func (client *UDPClient) SendMessageAndReceive(message Message) (Message, error) {
	err := client.SendMessage(message)
	if err != nil {
		return Message{}, fmt.Errorf("natgo: error sending binding request: %w", err)
	}

	response, err := client.GetMessage()
	if err != nil {
		return Message{}, fmt.Errorf("natgo: error receiving message: %w", err)
	}

	if response.TransactionID != message.TransactionID {
		// ignore
	}

	return response, nil
}
