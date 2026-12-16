package stun

import (
	"errors"
	"net/netip"
)

type Binding struct {
	Local  netip.AddrPort
	Mapped netip.AddrPort
}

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
		return Binding{}, errors.New("stun: bind error (server failure)")
	}

	mapped, err := response.MappedAddress()
	if err != nil {
		return Binding{}, err
	}

	if !mapped.IsValid() {
		return Binding{}, errors.New("stun: bind error (invalid mapped address)")
	}

	binding := Binding{Local: client.LocalAddr(), Mapped: mapped}
	return binding, nil
}
