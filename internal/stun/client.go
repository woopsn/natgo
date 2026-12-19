package stun

import (
	"errors"
	"net/netip"
)

// A Client exchanges STUN messages with one server at a time.
type Client interface {
	// Open prepares the client to exchange messages with the server at addr.
	Open(addr netip.AddrPort) error
	// LocalAddr returns the client's local address, or the zero AddrPort if
	// the client is not open.
	LocalAddr() netip.AddrPort
	// SendMessage sends one message to the server.
	SendMessage(Message) error
	// ReceiveMessage waits for one message from the server.
	ReceiveMessage() (Message, error)
	// SendMessageAndReceive sends a request and returns the response with the
	// same transaction ID.
	SendMessageAndReceive(Message) (Message, error)
	// Close releases the client's socket. Closing a closed client does nothing.
	Close() error
}

// ErrNotOpen is returned when a Client is used before Open.
var ErrNotOpen = errors.New("stun: client not open")
