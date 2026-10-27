package stun

import (
	"crypto/rand"
	"encoding/binary"
)

type Message struct {
	Type uint16
	Length uint16
	MagicCookie uint32
	TransactionID [12]uint8
	Attributes []Attribute
}

type Attribute struct {
	Type uint16
	Value []byte
}

// NewBindingRequest returns Binding Message with no attributes
func NewBindingRequest() (Message) {
	header := Message{
		Type: 0x0001,
		Length: 0x0000,
		MagicCookie: 0x2112A442,
	}
	rand.Read(header.TransactionID[:])

	return header
}

func (message *Message) AppendAttribute(a Attribute) {
	message.Attributes = append(message.Attributes, a)
}

func (message *Message)Encode() []byte {
	message.Length = 0
	for _, a := range message.Attributes {
		paddedAttrLen := (len(a.Value) + 3) &^ 3
		message.Length += uint16(4 + paddedAttrLen)
	}

	buf := make([]byte, 0, 20 + message.Length) // Message header is 20 bytes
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
