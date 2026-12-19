package stun

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// A TCPClient is a Client that opens a new TCP connection for each server,
// always from the same local port.
type TCPClient struct {
	Connection *net.TCPConn
	Ti         time.Duration // SendMessageAndReceive timeout (39.5s if zero)
	LocalPort  uint16
}

// NewTCPClient returns a TCPClient that connects from local port 9298.
func NewTCPClient() *TCPClient {
	return &TCPClient{LocalPort: 9298}
}

// Open closes any current connection and connects to addr from c.LocalPort.
func (c *TCPClient) Open(addr netip.AddrPort) error {
	if c.Connection != nil {
		if err := c.Close(); err != nil {
			return err
		}
	}

	// set SO_REUSEADDR to use same port for every Open
	dialer := net.Dialer{
		Timeout:   5 * time.Second,
		LocalAddr: &net.TCPAddr{Port: int(c.LocalPort)},
		Control: func(network, address string, raw syscall.RawConn) error {
			var serr error
			err := raw.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				if serr == nil {
					serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, unix.SO_REUSEPORT, 1)
				}
			})
			if err != nil {
				return err
			}
			return serr
		},
	}

	conn, err := dialer.Dial("tcp4", addr.String())
	if err != nil {
		return fmt.Errorf("stun: dial: %w", err)
	}

	c.Connection = conn.(*net.TCPConn)
	return nil
}

// LocalAddr returns the local address of the connection, or the zero
// AddrPort if there is none.
func (c *TCPClient) LocalAddr() netip.AddrPort {
	if c.Connection == nil {
		return netip.AddrPort{}
	}

	return c.Connection.LocalAddr().(*net.TCPAddr).AddrPort()
}

// Close closes the connection, if there is one.
func (c *TCPClient) Close() error {
	if c.Connection == nil {
		return nil
	}

	if err := c.Connection.Close(); err != nil {
		return err
	}

	c.Connection = nil
	return nil
}

// SendMessage writes message to the connection. message.Peer is ignored.
func (c *TCPClient) SendMessage(message Message) error {
	if c.Connection == nil {
		return ErrNotOpen
	}

	if _, err := c.Connection.Write(message.Encode()); err != nil {
		return fmt.Errorf("stun: socket write failed: %w", err)
	}

	return nil
}

// ReceiveMessage reads one message from the connection, using the header's
// length field to find where it ends.
func (c *TCPClient) ReceiveMessage() (Message, error) {
	if c.Connection == nil {
		return Message{}, ErrNotOpen
	}

	header := make([]byte, headerSize)
	if _, err := io.ReadFull(c.Connection, header); err != nil {
		return Message{}, fmt.Errorf("stun: read: %w", err)
	}

	message, err := DecodeHeader(header)
	if err != nil {
		return Message{}, err
	}

	body := make([]byte, message.Length)
	if _, err := io.ReadFull(c.Connection, body); err != nil {
		return Message{}, fmt.Errorf("stun: read: %w", err)
	}

	resp, err := Decode(slices.Concat(header, body))
	if err != nil {
		return Message{}, err
	}

	resp.Peer = c.Connection.RemoteAddr().(*net.TCPAddr).AddrPort()

	return resp, nil
}

// SendMessageAndReceive sends message and waits up to c.Ti for the response.
// On a timeout the error wraps os.ErrDeadlineExceeded.
func (c *TCPClient) SendMessageAndReceive(message Message) (Message, error) {
	if err := c.SendMessage(message); err != nil {
		return Message{}, err
	}

	ti := c.Ti

	if ti == 0 {
		ti = 39500 * time.Millisecond
	}

	if err := c.Connection.SetReadDeadline(time.Now().Add(ti)); err != nil {
		return Message{}, fmt.Errorf("stun: failed to set socket timeout: %w", err)
	}

	response, err := c.ReceiveMessage()
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return Message{}, fmt.Errorf("stun: no response within %v: %w", ti, os.ErrDeadlineExceeded)
	case err != nil:
		return Message{}, err
	}

	if response.TransactionID != message.TransactionID {
		return Message{}, errors.New("stun: transaction id mismatch")
	}

	return response, nil
}
