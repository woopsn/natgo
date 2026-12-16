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
	TransactionID [12]byte
	Attributes    []Attribute

	// off-wire metadata
	Peer netip.AddrPort
}

type Attribute struct {
	Type  uint16
	Value []byte
}

const (
	magicCookie = 0x2112A442

	BindingRequest  = 0x0001
	BindingResponse = 0x0101
	BindingError    = 0x0111

	headerSize = 20

	attrXORMappedAddress = 0x0020
	familyIPv4           = 0x01
	familyIPv6           = 0x02
)

var ErrInvalidMessage = errors.New("stun: invalid message")

// NewBindingRequest returns Binding Message with no attributes
func NewBindingRequest() Message {
	header := Message{
		Type:        BindingRequest,
		Length:      0x0000,
		MagicCookie: magicCookie,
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

	buf := make([]byte, 0, headerSize+message.Length)
	buf = binary.BigEndian.AppendUint16(buf, message.Type)
	buf = binary.BigEndian.AppendUint16(buf, message.Length)
	buf = binary.BigEndian.AppendUint32(buf, message.MagicCookie)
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

	if len(buf) < headerSize {
		return message, ErrInvalidMessage
	}

	message.Type = binary.BigEndian.Uint16(buf[0:2])
	message.Length = binary.BigEndian.Uint16(buf[2:4])
	message.MagicCookie = binary.BigEndian.Uint32(buf[4:8])
	copy(message.TransactionID[:], buf[8:headerSize])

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

	if message.MagicCookie != magicCookie {
		return message, fmt.Errorf("%w: bad magic cookie %x", ErrInvalidMessage, message.MagicCookie)
	}

	if (message.Length & 0x03) != 0 {
		return message, fmt.Errorf("%w: message length %d is unpadded", ErrInvalidMessage, message.Length)
	}

	if headerSize+int(message.Length) != len(buf) {
		return message, fmt.Errorf("%w: message length mismatch (%d vs %d)", ErrInvalidMessage, message.Length, len(buf))
	}

	data := buf[headerSize:]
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

func (message *Message) MappedAddress() (netip.AddrPort, error) {
	buf, port, err := message.mappedAddress()

	if err != nil {
		return netip.AddrPort{}, err
	}

	if buf == nil {
		return netip.AddrPort{}, nil
	}

	ip, parsed := netip.AddrFromSlice(buf)

	if !parsed {
		return netip.AddrPort{}, errors.New("stun: invalid address attribute")
	}

	return netip.AddrPortFrom(ip, port), nil
}

// See rfc8489 14.2
func (message *Message) mappedAddress() ([]byte, uint16, error) {
	var attr *Attribute
	for i := range message.Attributes {
		if message.Attributes[i].Type == attrXORMappedAddress {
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
	port := binary.BigEndian.Uint16(attr.Value[2:4]) ^ (magicCookie >> 16)

	if (family == familyIPv4 && len(attr.Value) != 8) || (family == familyIPv6 && len(attr.Value) != 20) {
		return nil, 0, fmt.Errorf("stun: XOR-MAPPED-ADDRESS attribute has invalid length (%d)", len(attr.Value))
	}

	var addr []byte
	var key []byte = binary.BigEndian.AppendUint32(nil, magicCookie)

	if family == familyIPv4 {
		addr = make([]byte, 4)
	} else if family == familyIPv6 {
		key = append(key, message.TransactionID[:]...)
		addr = make([]byte, 16)
	} else {
		return nil, 0, fmt.Errorf("%w: unknown network family", ErrInvalidMessage)
	}

	for i := range addr {
		addr[i] = attr.Value[4+i] ^ key[i]
	}

	return addr, port, nil
}
