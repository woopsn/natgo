package stun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"
)

// A UDPClient is a Client that sends every message from one UDP socket and
// retransmits requests as RFC 8489 §6.2.1 describes.
type UDPClient struct {
	Connection *net.UDPConn
	RTO        time.Duration // initial retransmission timeout (500ms if zero)
}

// NewUDPClient returns a UDPClient with the default RTO.
func NewUDPClient() *UDPClient {
	return &UDPClient{}
}

// Open opens the client's socket if it is not open already. The socket is
// not connected, so addr is unused: each message goes to its Peer.
func (c *UDPClient) Open(addr netip.AddrPort) error {
	if c.Connection != nil {
		return nil
	}

	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return fmt.Errorf("stun: listen: %w", err)
	}

	c.Connection = conn
	return nil
}

// LocalAddr returns the local address of the socket, or the zero AddrPort if
// it is not open.
func (c *UDPClient) LocalAddr() netip.AddrPort {
	if c.Connection == nil {
		return netip.AddrPort{}
	}

	return c.Connection.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Close closes the socket, if it is open.
func (c *UDPClient) Close() error {
	if c.Connection == nil {
		return nil
	}

	if err := c.Connection.Close(); err != nil {
		return err
	}

	c.Connection = nil
	return nil
}

// SendMessage sends message to message.Peer.
func (c *UDPClient) SendMessage(message Message) error {
	if c.Connection == nil {
		return ErrNotOpen
	}

	if _, err := c.Connection.WriteToUDPAddrPort(message.Encode(), message.Peer); err != nil {
		return fmt.Errorf("stun: socket write failed: %w", err)
	}

	return nil
}

// ReceiveMessage reads one datagram and decodes it. message.Peer is set to
// the sender.
func (c *UDPClient) ReceiveMessage() (Message, error) {
	if c.Connection == nil {
		return Message{}, ErrNotOpen
	}

	buf := make([]byte, 1500)

	n, addr, err := c.Connection.ReadFromUDPAddrPort(buf)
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

// SendMessageAndReceive sends message, retransmitting with exponential
// backoff, until a response with the same transaction ID arrives. It skips
// datagrams that fail to decode or belong to other transactions.
func (c *UDPClient) SendMessageAndReceive(message Message) (Message, error) {
	const (
		rc = 7  // requests to send (Rc)
		rm = 16 // final wait, in RTOs (Rm)
	)

	rto := c.RTO
	if rto == 0 {
		rto = 500 * time.Millisecond
	}

	wait := rto

	for tx := 1; tx <= rc; tx++ {
		err := c.SendMessage(message)
		if err != nil {
			return Message{}, err
		}

		if tx < rc {
			err = c.Connection.SetReadDeadline(time.Now().Add(wait))
		} else {
			// final deadline
			err = c.Connection.SetReadDeadline(time.Now().Add(rm * rto))
		}

		if err != nil {
			return Message{}, fmt.Errorf("stun: failed to set socket timeout: %w", err)
		}

		for {
			response, err := c.ReceiveMessage()
			if errors.Is(err, os.ErrDeadlineExceeded) {
				wait *= 2
				break
			}
			if errors.Is(err, ErrInvalidMessage) {
				continue // packet failed to decode, ignore
			}
			if err != nil {
				return Message{}, err
			}

			if response.TransactionID != message.TransactionID {
				continue // ignore
			}

			return response, nil
		}
	}

	return Message{}, errors.New("stun: did not receive response")
}
