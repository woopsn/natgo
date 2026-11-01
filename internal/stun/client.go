package stun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"
)

type UDPClient struct {
	Server     netip.AddrPort
	Connection net.Conn
	RTO        time.Duration // initial retransmission timeout (500ms if zero)
}

func NewUDPClient() UDPClient {
	return UDPClient{}
}

func (client *UDPClient) Open() error {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(client.Server))
	if err != nil {
		return fmt.Errorf("stun: dial: %w", err)
	}

	client.Connection = conn
	return nil
}

func (client *UDPClient) Close() error {
	if client.Connection == nil {
		return nil
	}

	return client.Connection.Close()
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
	rto := client.RTO
	if rto == 0 {
		rto = 500 * time.Millisecond
	}

	wait := rto
	rc := 7
	rm := 16

	tx := 0

	for tx < rc {
		err := client.SendMessage(message)
		if err != nil {
			return Message{}, fmt.Errorf("stun: error sending message: %w", err)
		}

		tx += 1

		if tx < rc {
			client.Connection.SetReadDeadline(time.Now().Add(wait))
		} else {
			// final deadline
			client.Connection.SetReadDeadline(time.Now().Add(time.Duration(rm) * rto))
		}

		for {
			response, err := client.GetMessage()
			if errors.Is(err, os.ErrDeadlineExceeded) {
				wait *= 2
				break
			} else if err != nil {
				return Message{}, fmt.Errorf("stun: error receiving message: %w", err)
			}

			if response.TransactionID != message.TransactionID {
				continue // ignore
			}

			return response, nil
		}
	}

	return Message{}, fmt.Errorf("stun: did not receive response")
}
