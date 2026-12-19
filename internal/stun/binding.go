package stun

import (
	"errors"
	"fmt"
	"net/netip"
)

// A Binding is a client's local address and the address a STUN server saw it as.
type Binding struct {
	Local  netip.AddrPort
	Mapped netip.AddrPort
}

// GetBinding opens client to server, sends a Binding request and returns the binding.
func GetBinding(client Client, server netip.AddrPort) (Binding, error) {
	if err := client.Open(server); err != nil {
		return Binding{}, err
	}

	message := NewBindingRequest()
	message.Peer = server

	response, err := client.SendMessageAndReceive(message)
	if err != nil {
		return Binding{}, err
	}

	if response.Type != BindingResponse {
		return Binding{}, fmt.Errorf("stun: binding failed: response type %#06x", response.Type)
	}

	mapped, err := response.MappedAddress()
	if err != nil {
		return Binding{}, err
	}

	if !mapped.IsValid() {
		return Binding{}, errors.New("stun: binding response has no mapped address")
	}

	binding := Binding{Local: client.LocalAddr(), Mapped: mapped}
	return binding, nil
}
