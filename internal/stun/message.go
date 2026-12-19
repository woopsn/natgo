package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// A Message is a STUN message: a 20-byte header followed by attributes.
type Message struct {
	Type          uint16
	Length        uint16
	MagicCookie   uint32
	TransactionID [12]byte
	Attributes    []Attribute

	// Peer is where the message is sent to or came from. It is not encoded.
	Peer netip.AddrPort
}

// An Attribute is one STUN attribute. Value is unpadded.
type Attribute struct {
	Type  uint16
	Value []byte
}

// Message types (RFC 8489 §5).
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

// AppendAttribute adds a to the end of the message's attributes.
func (m *Message) AppendAttribute(a Attribute) {
	m.Attributes = append(m.Attributes, a)
}

// Encode returns the message in wire format, padding each attribute to a
// multiple of 4 bytes. It sets m.Length to match.
func (m *Message) Encode() []byte {
	m.Length = 0
	for _, a := range m.Attributes {
		paddedAttrLen := (len(a.Value) + 3) &^ 3
		m.Length += uint16(4 + paddedAttrLen)
	}

	buf := make([]byte, 0, headerSize+m.Length)
	buf = binary.BigEndian.AppendUint16(buf, m.Type)
	buf = binary.BigEndian.AppendUint16(buf, m.Length)
	buf = binary.BigEndian.AppendUint32(buf, m.MagicCookie)
	buf = append(buf, m.TransactionID[:]...)

	for _, a := range m.Attributes {
		paddedAttrLen := (len(a.Value) + 3) &^ 3
		buf = binary.BigEndian.AppendUint16(buf, a.Type)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(a.Value))) // Attribute length field is unpadded
		buf = append(buf, a.Value...)
		buf = append(buf, make([]byte, paddedAttrLen-len(a.Value))...)
	}

	return buf
}

// DecodeHeader decodes the 20-byte header at the start of buf, without
// checking it or reading attributes. Use Decode for a whole message.
func DecodeHeader(buf []byte) (Message, error) {
	if len(buf) < headerSize {
		return Message{}, ErrInvalidMessage
	}

	var message Message
	message.Type = binary.BigEndian.Uint16(buf[0:2])
	message.Length = binary.BigEndian.Uint16(buf[2:4])
	message.MagicCookie = binary.BigEndian.Uint32(buf[4:8])
	copy(message.TransactionID[:], buf[8:headerSize])

	return message, nil
}

// Decode decodes and checks a whole STUN message, which must fill buf
// exactly. Its errors wrap ErrInvalidMessage.
func Decode(buf []byte) (Message, error) {
	message, err := DecodeHeader(buf)
	if err != nil {
		return Message{}, err
	}

	if message.Type&0xC000 != 0 {
		return Message{}, fmt.Errorf("%w: invalid type %x", ErrInvalidMessage, message.Type)
	}

	if message.MagicCookie != magicCookie {
		return Message{}, fmt.Errorf("%w: bad magic cookie %x", ErrInvalidMessage, message.MagicCookie)
	}

	if message.Length&0x03 != 0 {
		return Message{}, fmt.Errorf("%w: message length %d is unpadded", ErrInvalidMessage, message.Length)
	}

	if headerSize+int(message.Length) != len(buf) {
		return Message{}, fmt.Errorf("%w: message length mismatch (%d vs %d)", ErrInvalidMessage, message.Length, len(buf))
	}

	data := buf[headerSize:]
	for len(data) >= 4 {
		t := binary.BigEndian.Uint16(data[0:2])
		l := int(binary.BigEndian.Uint16(data[2:4]))

		paddedAttrLen := (l + 3) &^ 3

		if len(data) < 4+paddedAttrLen {
			return Message{}, fmt.Errorf("%w: message not long enough for attribute", ErrInvalidMessage)
		}

		attribute := Attribute{Type: t, Value: data[4 : 4+l]}

		message.Attributes = append(message.Attributes, attribute)

		data = data[4+paddedAttrLen:]
	}

	return message, nil
}

// MappedAddress returns the address in the message's XOR-MAPPED-ADDRESS
// attribute, or the zero AddrPort if the message has none.
func (m *Message) MappedAddress() (netip.AddrPort, error) {
	buf, port, err := m.mappedAddress()
	if err != nil {
		return netip.AddrPort{}, err
	}

	if buf == nil {
		return netip.AddrPort{}, nil
	}

	ip, ok := netip.AddrFromSlice(buf)
	if !ok {
		return netip.AddrPort{}, errors.New("stun: invalid address attribute")
	}

	return netip.AddrPortFrom(ip, port), nil
}

// mappedAddress returns the address bytes and port in the message's
// XOR-MAPPED-ADDRESS attribute, or nil if the message has none. See RFC 8489
// §14.2.
func (m *Message) mappedAddress() ([]byte, uint16, error) {
	var attr *Attribute
	for i := range m.Attributes {
		if m.Attributes[i].Type == attrXORMappedAddress {
			attr = &m.Attributes[i]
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

	key := binary.BigEndian.AppendUint32(nil, magicCookie)

	var addr []byte
	switch family {
	case familyIPv4:
		addr = make([]byte, 4)
	case familyIPv6:
		key = append(key, m.TransactionID[:]...)
		addr = make([]byte, 16)
	default:
		return nil, 0, fmt.Errorf("%w: unknown network family", ErrInvalidMessage)
	}

	for i := range addr {
		addr[i] = attr.Value[4+i] ^ key[i]
	}

	return addr, port, nil
}
