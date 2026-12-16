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

func NewUDPClient() *UDPClient {
	return &UDPClient{}
}

func (client *UDPClient) Open(addr netip.AddrPort) error {
	if client.Connection != nil {
		return nil
	}

	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return fmt.Errorf("stun: listen: %w", err)
	}

	client.Connection = conn
	return nil
}

func (client *UDPClient) LocalAddr() netip.AddrPort {
	if client.Connection == nil {
		return netip.AddrPort{}
	}

	return client.Connection.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (client *UDPClient) Close() error {
	if client.Connection == nil {
		return nil
	}

	if err := client.Connection.Close(); err != nil {
		return err
	}

	client.Connection = nil
	return nil
}

func (client *UDPClient) SendMessage(message Message) error {
	if client.Connection == nil {
		return errors.New("stun: client must open connection")
	}

	if _, err := client.Connection.WriteToUDPAddrPort(message.Encode(), message.Peer); err != nil {
		return fmt.Errorf("stun: socket write failed: %w", err)
	}

	return nil
}

func (client *UDPClient) ReceiveMessage() (Message, error) {
	if client.Connection == nil {
		return Message{}, errors.New("stun: client must open connection")
	}

	buf := make([]byte, 1500)

	n, addr, err := client.Connection.ReadFromUDPAddrPort(buf)
	if err != nil {
		return Message{}, fmt.Errorf("stun: read: %w", err)
	}

	resp, err := Decode(buf[:n])
	if err != nil {
		return Message{}, err
	}

	resp.Peer = addr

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

	for tx := 1; tx <= rc; tx++ {
		err := client.SendMessage(message)
		if err != nil {
			return Message{}, err
		}

		if tx < rc {
			err = client.Connection.SetReadDeadline(time.Now().Add(wait))
		} else {
			// final deadline
			err = client.Connection.SetReadDeadline(time.Now().Add(time.Duration(rm) * rto))
		}

		if err != nil {
			return Message{}, fmt.Errorf("stun: failed to set socket timeout: %w", err)
		}

		for {
			response, err := client.ReceiveMessage()
			if errors.Is(err, os.ErrDeadlineExceeded) {
				wait *= 2
				break
			} else if errors.Is(err, ErrInvalidMessage) {
				continue // packet failed to decode, ignore
			} else if err != nil {
				return Message{}, fmt.Errorf("stun: failed to receive message: %w", err)
			}

			if response.TransactionID != message.TransactionID {
				continue // ignore
			}

			return response, nil
		}
	}

	return Message{}, errors.New("stun: did not receive response")
}
