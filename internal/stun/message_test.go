package stun

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestEncode(t *testing.T) {
	tests := []struct {
		name  string
		attrs []Attribute
		want  []byte // everything after the 20-byte header
		len   uint16
	}{
		{"no attributes", nil, nil, 0},
		{"needs padding", []Attribute{{0x8022, []byte("natgo")}},
			[]byte{0x80, 0x22, 0x00, 0x05, 'n', 'a', 't', 'g', 'o', 0, 0, 0}, 12},
		{"already aligned", []Attribute{{0x8022, []byte("abcd")}},
			[]byte{0x80, 0x22, 0x00, 0x04, 'a', 'b', 'c', 'd'}, 8},
		{"empty value", []Attribute{{0x8022, nil}},
			[]byte{0x80, 0x22, 0x00, 0x00}, 4},
		{"two attributes", []Attribute{{0x0003, []byte{1}}, {0x8022, []byte("ab")}},
			[]byte{0x00, 0x03, 0x00, 0x01, 1, 0, 0, 0, 0x80, 0x22, 0x00, 0x02, 'a', 'b', 0, 0}, 16},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewBindingRequest()
			for _, a := range tt.attrs {
				m.AppendAttribute(a)
			}
			got := m.Encode()

			wantHeader := []byte{0x00, 0x01, byte(tt.len >> 8), byte(tt.len), 0x21, 0x12, 0xA4, 0x42}
			if !bytes.Equal(got[:8], wantHeader) {
				t.Errorf("header = % x, want % x", got[:8], wantHeader)
			}
			if !bytes.Equal(got[8:20], m.TransactionID[:]) {
				t.Errorf("transaction ID = % x, want % x", got[8:20], m.TransactionID)
			}
			if !bytes.Equal(got[20:], tt.want) {
				t.Errorf("attributes = % x, want % x", got[20:], tt.want)
			}
			if len(got) != 20+int(tt.len) {
				t.Errorf("len = %d, want %d", len(got), 20+int(tt.len))
			}
		})
	}
}

// stunHeader returns a 20-byte Binding success response header with the
// given message length and an all-zero transaction ID.
func stunHeader(length uint16) []byte {
	b := []byte{0x01, 0x01, byte(length >> 8), byte(length), 0x21, 0x12, 0xA4, 0x42}
	return append(b, make([]byte, 12)...)
}

// withByte returns b with b[i] set to v.
func withByte(b []byte, i int, v byte) []byte {
	b[i] = v
	return b
}

// checkAttributes compares attribute lists. bytes.Equal treats nil and empty
// values as equal, so an empty attribute may decode to either.
func checkAttributes(t *testing.T, got, want []Attribute) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d attributes, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].Type != want[i].Type || !bytes.Equal(got[i].Value, want[i].Value) {
			t.Errorf("attribute %d = {%#06x % x}, want {%#06x % x}",
				i, got[i].Type, got[i].Value, want[i].Type, want[i].Value)
		}
	}
}

func TestDecodeRoundTrip(t *testing.T) {
	tests := []struct {
		name  string
		attrs []Attribute
	}{
		{"no attributes", nil},
		{"needs padding", []Attribute{{0x8022, []byte("natgo")}}},
		{"already aligned", []Attribute{{0x8022, []byte("abcd")}}},
		{"empty value", []Attribute{{0x8022, nil}}},
		{"two attributes", []Attribute{{0x0003, []byte{1}}, {0x8022, []byte("ab")}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := NewBindingRequest()
			for _, a := range tt.attrs {
				want.AppendAttribute(a)
			}
			got, err := Decode(want.Encode())
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if got.Type != want.Type || got.Length != want.Length ||
				got.MagicCookie != want.MagicCookie || got.TransactionID != want.TransactionID {
				t.Errorf("header = {%#06x %d %#x % x}, want {%#06x %d %#x % x}",
					got.Type, got.Length, got.MagicCookie, got.TransactionID,
					want.Type, want.Length, want.MagicCookie, want.TransactionID)
			}
			checkAttributes(t, got.Attributes, want.Attributes)
		})
	}
}

// TestDecodeRFC5769 decodes the sample IPv4 Binding response from RFC 5769
// section 2.2, which was produced by a real STUN implementation.
func TestDecodeRFC5769(t *testing.T) {
	msg := []byte{
		0x01, 0x01, 0x00, 0x3c, // Binding success response, length 60
		0x21, 0x12, 0xa4, 0x42, // magic cookie
		0xb7, 0xe7, 0xa7, 0x01, // transaction ID
		0xbc, 0x34, 0xd6, 0x86,
		0xfa, 0x87, 0xdf, 0xae,
		0x80, 0x22, 0x00, 0x0b, // SOFTWARE, length 11
		0x74, 0x65, 0x73, 0x74, // "test vector", padded with a space
		0x20, 0x76, 0x65, 0x63, // (padding may be any value, not just zero)
		0x74, 0x6f, 0x72, 0x20,
		0x00, 0x20, 0x00, 0x08, // XOR-MAPPED-ADDRESS, length 8
		0x00, 0x01, 0xa1, 0x47, // IPv4, port 32853 XOR 0x2112
		0xe1, 0x12, 0xa6, 0x43, // 192.0.2.1 XOR magic cookie
		0x00, 0x08, 0x00, 0x14, // MESSAGE-INTEGRITY, length 20
		0x2b, 0x91, 0xf5, 0x99, // HMAC-SHA1
		0xfd, 0x9e, 0x90, 0xc3,
		0x8c, 0x74, 0x89, 0xf9,
		0x2a, 0xf9, 0xba, 0x53,
		0xf0, 0x6b, 0xe7, 0xd7,
		0x80, 0x28, 0x00, 0x04, // FINGERPRINT, length 4
		0xc0, 0x7d, 0x4c, 0x96, // CRC32
	}

	got, err := Decode(msg)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	wantID := [12]byte{0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae}
	if got.Type != 0x0101 || got.Length != 60 || got.MagicCookie != 0x2112A442 || got.TransactionID != wantID {
		t.Errorf("header = {%#06x %d %#x % x}, want {0x0101 60 0x2112a442 % x}",
			got.Type, got.Length, got.MagicCookie, got.TransactionID, wantID)
	}
	checkAttributes(t, got.Attributes, []Attribute{
		{0x8022, []byte("test vector")},
		{0x0020, []byte{0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43}},
		{0x0008, msg[52:72]},
		{0x8028, msg[76:80]},
	})
}

// TestDecodeErrors feeds Decode malformed packets. Each must return an error;
// a panic (such as slicing past the end of the input) also fails the test.
func TestDecodeErrors(t *testing.T) {
	tests := []struct {
		name string
		b    []byte
	}{
		{"empty", nil},
		{"shorter than header", stunHeader(0)[:19]},
		{"top two bits set", withByte(stunHeader(0), 0, 0xC1)},
		{"wrong magic cookie", withByte(stunHeader(0), 7, 0x00)},
		{"length not a multiple of 4", append(stunHeader(2), 0, 0)},
		{"length past end of data", stunHeader(8)},
		{"data past end of length", append(stunHeader(0), 0, 0, 0, 0)},
		{"attribute past end of message", append(stunHeader(8), 0x80, 0x22, 0x00, 0x08, 'a', 'b', 'c', 'd')},
		{"attribute length overflows", append(stunHeader(4), 0x80, 0x22, 0xff, 0xff)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Decode(tt.b); err == nil {
				t.Errorf("Decode(% x) returned no error", tt.b)
			}
		})
	}
}

// TestDecodeHeader checks that DecodeHeader parses the header fields without
// validating them or looking at the body, which Decode rejects.
func TestDecodeHeader(t *testing.T) {
	b := []byte{
		0xC1, 0x01, 0x00, 0x05, // top bits set, unpadded length
		0xde, 0xad, 0xbe, 0xef, // wrong magic cookie
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
		0xff, // trailing byte, length mismatch
	}
	got, err := DecodeHeader(b)
	if err != nil {
		t.Fatalf("DecodeHeader: %v", err)
	}
	wantID := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	if got.Type != 0xC101 || got.Length != 5 || got.MagicCookie != 0xdeadbeef || got.TransactionID != wantID {
		t.Errorf("header = {%#06x %d %#x % x}, want {0xc101 5 0xdeadbeef % x}",
			got.Type, got.Length, got.MagicCookie, got.TransactionID, wantID)
	}
	if got.Attributes != nil {
		t.Errorf("attributes = %+v, want none", got.Attributes)
	}

	if _, err := DecodeHeader(b[:19]); err == nil {
		t.Error("DecodeHeader of 19 bytes returned no error")
	}
}

// TestPeerOffWire checks that Peer is metadata only: Encode ignores it and
// Decode leaves it unset.
func TestPeerOffWire(t *testing.T) {
	m := NewBindingRequest()
	m.AppendAttribute(Attribute{0x8022, []byte("natgo")})
	want := m.Encode()

	m.Peer = netip.MustParseAddrPort("192.0.2.1:3478")
	if got := m.Encode(); !bytes.Equal(got, want) {
		t.Errorf("Encode with Peer = % x, want % x", got, want)
	}

	got, err := Decode(want)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got.Peer.IsValid() {
		t.Errorf("decoded Peer = %v, want unset", got.Peer)
	}
}

func TestMappedAddress(t *testing.T) {
	// Transaction ID shared by the RFC 5769 sample responses; IPv6 addresses
	// are XORed with it as well as the magic cookie.
	rfcID := [12]byte{0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae}
	// XOR-MAPPED-ADDRESS values from RFC 5769 sections 2.2 and 2.3.
	ipv4 := Attribute{0x0020, []byte{0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43}}
	ipv6 := Attribute{0x0020, []byte{
		0x00, 0x02, 0xa1, 0x47,
		0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79,
		0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9,
	}}

	tests := []struct {
		name    string
		attrs   []Attribute
		want    netip.AddrPort
		wantErr bool
	}{
		{"ipv4", []Attribute{ipv4}, netip.MustParseAddrPort("192.0.2.1:32853"), false},
		{"ipv4 after other attributes", []Attribute{{0x8022, []byte("test vector")}, ipv4},
			netip.MustParseAddrPort("192.0.2.1:32853"), false},
		{"ipv6", []Attribute{ipv6},
			netip.MustParseAddrPort("[2001:db8:1234:5678:11:2233:4455:6677]:32853"), false},
		{"no attributes", nil, netip.AddrPort{}, false},
		{"no address attribute", []Attribute{{0x8022, []byte("natgo")}}, netip.AddrPort{}, false},
		{"shorter than family and port", []Attribute{{0x0020, []byte{0x00, 0x01, 0xa1}}}, netip.AddrPort{}, true},
		{"ipv4 wrong length", []Attribute{{0x0020, ipv4.Value[:6]}}, netip.AddrPort{}, true},
		{"ipv6 wrong length", []Attribute{{0x0020, ipv6.Value[:12]}}, netip.AddrPort{}, true},
		{"unknown family", []Attribute{{0x0020, withByte(bytes.Clone(ipv4.Value), 1, 0x03)}}, netip.AddrPort{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := Message{TransactionID: rfcID, Attributes: tt.attrs}
			got, err := m.MappedAddress()
			if (err != nil) != tt.wantErr {
				t.Fatalf("MappedAddress() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("MappedAddress() = %v, want %v", got, tt.want)
			}
		})
	}
}
