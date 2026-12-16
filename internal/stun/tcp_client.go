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

type TCPClient struct {
	Connection *net.TCPConn
	Ti         time.Duration // ReceiveMessage timeout (39.5s if zero)
	LocalPort  uint16
}

func NewTCPClient() *TCPClient {
	return &TCPClient{LocalPort: 9298}
}

func (client *TCPClient) Open(addr netip.AddrPort) error {
	if client.Connection != nil {
		if err := client.Close(); err != nil {
			return err
		}
	}

	// set SO_REUSEADDR to use same port for every Open
	dialer := net.Dialer{
		Timeout:   5 * time.Second,
		LocalAddr: &net.TCPAddr{Port: int(client.LocalPort)},
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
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

	client.Connection = conn.(*net.TCPConn)
	return nil
}

func (client *TCPClient) LocalAddr() netip.AddrPort {
	if client.Connection == nil {
		return netip.AddrPort{}
	}

	return client.Connection.LocalAddr().(*net.TCPAddr).AddrPort()
}

func (client *TCPClient) Close() error {
	if client.Connection == nil {
		return nil
	}

	if err := client.Connection.Close(); err != nil {
		return err
	}

	client.Connection = nil
	return nil
}

func (client *TCPClient) SendMessage(message Message) error {
	if client.Connection == nil {
		return errors.New("stun: client must open connection")
	}

	data := message.Encode()

	_, err := client.Connection.Write(data)
	if err != nil {
		return fmt.Errorf("stun: socket write failed: %w", err)
	}

	return nil
}

func (client *TCPClient) ReceiveMessage() (Message, error) {
	if client.Connection == nil {
		return Message{}, errors.New("stun: client must open connection")
	}

	header := make([]byte, headerSize)

	_, err := io.ReadFull(client.Connection, header)
	if err != nil {
		return Message{}, fmt.Errorf("stun: read: %w", err)
	}

	message, err := DecodeHeader(header)

	if err != nil {
		return Message{}, err
	}

	body := make([]byte, message.Length)

	_, err = io.ReadFull(client.Connection, body)
	if err != nil {
		return Message{}, fmt.Errorf("stun: read: %w", err)
	}

	resp, err := Decode(slices.Concat(header, body))
	if err != nil {
		return Message{}, err
	}

	resp.Peer = client.Connection.RemoteAddr().(*net.TCPAddr).AddrPort()

	return resp, nil
}

func (client *TCPClient) SendMessageAndReceive(message Message) (Message, error) {
	err := client.SendMessage(message)
	if err != nil {
		return Message{}, err
	}

	ti := client.Ti

	if ti == 0 {
		ti = 39500 * time.Millisecond
	}

	if err := client.Connection.SetReadDeadline(time.Now().Add(ti)); err != nil {
		return Message{}, fmt.Errorf("stun: failed to set socket timeout: %w", err)
	}

	response, err := client.ReceiveMessage()
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return Message{}, fmt.Errorf("stun: response timed out: %w", err)
	} else if err != nil {
		return Message{}, fmt.Errorf("stun: receive error: %w", err)
	}

	if response.TransactionID != message.TransactionID {
		return Message{}, errors.New("stun: transaction id mismatch")
	}

	return response, nil
}
