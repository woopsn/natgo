package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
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

func Decode(buf []byte) (Message, error) {
	var message Message

	if len(buf) < 20 {
		return message, fmt.Errorf("stun: incomplete header")
	}

	message.Type = binary.BigEndian.Uint16(buf[0:2])
	message.Length = binary.BigEndian.Uint16(buf[2:4])
	message.MagicCookie = binary.BigEndian.Uint32(buf[4:8])
	copy(message.TransactionID[:], buf[8:20])

	if (message.Type & 0xC000) != 0 {
		return message, fmt.Errorf("stun: invalid type %x", message.Type)
	}
	
	if message.MagicCookie != 0x2112A442 {
		return message, fmt.Errorf("stun: bad magic cookie %x", message.MagicCookie)
	}

	if (message.Length & 0x000000003) != 0 {
		return message, fmt.Errorf("stun: message length %d is unpadded", message.Length)
	}

	if 20 + int(message.Length) != len(buf) {
		return message, fmt.Errorf("stun: message length mismatch (%d vs %d)", message.Length, len(buf))
	}

	data := buf[20:]
	for len(data) >= 4 {
		t := binary.BigEndian.Uint16(data[0:2])
		l := int(binary.BigEndian.Uint16(data[2:4]))

		paddedAttrLen := (l + 3) &^ 3

		if len(data) < 4+paddedAttrLen {
			return message, errors.New("stun: message not long enough for attribute")
		}

		attribute := Attribute{ Type: t, Value: data[4:4+l] }

		message.Attributes = append(message.Attributes, attribute)

		data = data[4+paddedAttrLen:]
	}

	return message, nil
}
