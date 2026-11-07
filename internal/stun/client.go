package stun

import (
	"net/netip"
)

type Client interface {
	Open(netip.AddrPort) error
	SendMessage(Message) error
	ReceiveMessage() (Message, error)
	SendMessageAndReceive(Message) (Message, error)
	Close() error
}
