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
	Connection *net.UDPConn
	RTO        time.Duration // initial retransmission timeout (500ms if zero)
}

func NewUDPClient() UDPClient {
	return UDPClient{}
}

func (client *UDPClient) Open() error {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return fmt.Errorf("stun: listen: %w", err)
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

func (client *UDPClient) SendMessage(server netip.AddrPort, message Message) error {
	if client.Connection == nil {
		return fmt.Errorf("stun: client must open connection")
	}

	if _, err := client.Connection.WriteToUDPAddrPort(message.Encode(), server); err != nil {
		return fmt.Errorf("stun: socket write failed: %w", err)
	}

	return nil
}

func (client *UDPClient) ReceiveMessage() (Message, netip.AddrPort, error) {
	if client.Connection == nil {
		return Message{}, netip.AddrPort{}, fmt.Errorf("stun: client must open connection")
	}

	buf := make([]byte, 1500)

	n, addr, err := client.Connection.ReadFromUDPAddrPort(buf)
	if err != nil {
		return Message{}, netip.AddrPort{}, fmt.Errorf("stun: read: %w", err)
	}

	resp, err := Decode(buf[:n])
	if err != nil {
		return Message{}, netip.AddrPort{}, err
	}

	return resp, addr, nil
}

func (client *UDPClient) SendMessageAndReceive(server netip.AddrPort, message Message) (Message, netip.AddrPort, error) {
	rto := client.RTO
	if rto == 0 {
		rto = 500 * time.Millisecond
	}

	wait := rto
	rc := 7
	rm := 16

	tx := 0

	for tx < rc {
		err := client.SendMessage(server, message)
		if err != nil {
			return Message{}, netip.AddrPort{}, fmt.Errorf("stun: error sending message: %w", err)
		}

		tx += 1

		if tx < rc {
			client.Connection.SetReadDeadline(time.Now().Add(wait))
		} else {
			// final deadline
			client.Connection.SetReadDeadline(time.Now().Add(time.Duration(rm) * rto))
		}

		for {
			response, addr, err := client.ReceiveMessage()
			if errors.Is(err, os.ErrDeadlineExceeded) {
				wait *= 2
				break
			} else if err != nil {
				return Message{}, netip.AddrPort{}, fmt.Errorf("stun: error receiving message: %w", err)
			}

			if response.TransactionID != message.TransactionID {
				continue // ignore
			}

			return response, addr, nil
		}
	}

	return Message{}, netip.AddrPort{}, fmt.Errorf("stun: did not receive response")
}
