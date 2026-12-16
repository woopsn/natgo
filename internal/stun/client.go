package stun

import (
	"net/netip"
)

type Client interface {
	Open(netip.AddrPort) error
	LocalAddr() netip.AddrPort
	SendMessage(Message) error
	ReceiveMessage() (Message, error)
	SendMessageAndReceive(Message) (Message, error)
	Close() error
}
