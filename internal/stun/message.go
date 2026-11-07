package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

type Message struct {
	Type          uint16
	Length        uint16
	MagicCookie   uint32
	TransactionID [12]uint8
	Attributes    []Attribute

	// off-wire metadata
	Peer netip.AddrPort
}

type Attribute struct {
	Type  uint16
	Value []byte
}

var ErrInvalidMessage = errors.New("stun: invalid message")

// NewBindingRequest returns Binding Message with no attributes
func NewBindingRequest() Message {
	header := Message{
		Type:        0x0001,
		Length:      0x0000,
		MagicCookie: 0x2112A442,
	}
	rand.Read(header.TransactionID[:])

	return header
}

func (message *Message) AppendAttribute(a Attribute) {
	message.Attributes = append(message.Attributes, a)
}

func (message *Message) Encode() []byte {
	message.Length = 0
	for _, a := range message.Attributes {
		paddedAttrLen := (len(a.Value) + 3) &^ 3
		message.Length += uint16(4 + paddedAttrLen)
	}

	buf := make([]byte, 0, 20+message.Length) // Message header is 20 bytes
	buf = binary.BigEndian.AppendUint16(buf, message.Type)
	buf = binary.BigEndian.AppendUint16(buf, message.Length)
	buf = binary.BigEndian.AppendUint32(buf, message.MagicCookie) // Should maybe hard code the value here
	buf = append(buf, message.TransactionID[:]...)

	for _, a := range message.Attributes {
		paddedAttrLen := (len(a.Value) + 3) &^ 3
		buf = binary.BigEndian.AppendUint16(buf, a.Type)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(a.Value))) // Attribute length field is unpadded
		buf = append(buf, a.Value...)
		buf = append(buf, make([]byte, paddedAttrLen-len(a.Value))...)
	}

	return buf
}

func DecodeHeader(buf []byte) (Message, error) {
	var message Message

	if len(buf) < 20 {
		return message, fmt.Errorf("%w", ErrInvalidMessage)
	}

	message.Type = binary.BigEndian.Uint16(buf[0:2])
	message.Length = binary.BigEndian.Uint16(buf[2:4])
	message.MagicCookie = binary.BigEndian.Uint32(buf[4:8])
	copy(message.TransactionID[:], buf[8:20])

	return message, nil
}

func Decode(buf []byte) (Message, error) {
	message, err := DecodeHeader(buf)

	if err != nil {
		return message, err
	}

	if (message.Type & 0xC000) != 0 {
		return message, fmt.Errorf("%w: invalid type %x", ErrInvalidMessage, message.Type)
	}

	if message.MagicCookie != 0x2112A442 {
		return message, fmt.Errorf("%w: bad magic cookie %x", ErrInvalidMessage, message.MagicCookie)
	}

	if (message.Length & 0x000000003) != 0 {
		return message, fmt.Errorf("%w: message length %d is unpadded", ErrInvalidMessage, message.Length)
	}

	if 20+int(message.Length) != len(buf) {
		return message, fmt.Errorf("%w: message length mismatch (%d vs %d)", ErrInvalidMessage, message.Length, len(buf))
	}

	data := buf[20:]
	for len(data) >= 4 {
		t := binary.BigEndian.Uint16(data[0:2])
		l := int(binary.BigEndian.Uint16(data[2:4]))

		paddedAttrLen := (l + 3) &^ 3

		if len(data) < 4+paddedAttrLen {
			return message, fmt.Errorf("%w: message not long enough for attribute", ErrInvalidMessage)
		}

		attribute := Attribute{Type: t, Value: data[4 : 4+l]}

		message.Attributes = append(message.Attributes, attribute)

		data = data[4+paddedAttrLen:]
	}

	return message, nil
}

func (message *Message) GetMappedAddress() (netip.AddrPort, error) {
	buf, port, err := message.getMappedAddress()

	if err != nil {
		return netip.AddrPort{}, err
	}

	if buf == nil {
		return netip.AddrPort{}, nil
	}

	ip, parsed := netip.AddrFromSlice(buf)

	if !parsed {
		return netip.AddrPort{}, fmt.Errorf("stun: invalid address attribute")
	}

	return netip.AddrPortFrom(ip, port), nil
}

// See rfc8489 14.2
func (message *Message) getMappedAddress() ([]byte, uint16, error) {
	var attr *Attribute
	for i := range message.Attributes {
		if message.Attributes[i].Type == 0x0020 {
			attr = &message.Attributes[i]
			break
		}
	}

	if attr == nil {
		return nil, 0, nil
	}

	if len(attr.Value) < 4 {
		return nil, 0, fmt.Errorf("stun: XOR-MAPPED-ADDRESS attribute has length %d", len(attr.Value))
	}

	family := attr.Value[1]
	port := binary.BigEndian.Uint16(attr.Value[2:4]) ^ 0x2112

	if (family == 0x01 && len(attr.Value) != 8) || (family == 0x02 && len(attr.Value) != 20) {
		return nil, 0, fmt.Errorf("stun: XOR-MAPPED-ADDRESS attribute has invalid length (%d)", len(attr.Value))
	}

	var key []byte
	var addr []byte

	if family == 0x01 {
		key = []byte{0x21, 0x12, 0xA4, 0x42}
		addr = make([]byte, 4)
	} else if family == 0x02 {
		key = append([]byte{0x21, 0x12, 0xA4, 0x42}, message.TransactionID[:]...)
		addr = make([]byte, 16)
	}

	if key == nil {
		return nil, 0, fmt.Errorf("stun: XOR-MAPPED-ADDRESS attribute has invalid family (%x)", family)
	}

	for i := range addr {
		addr[i] = attr.Value[4+i] ^ key[i]
	}

	return addr, port, nil
}
