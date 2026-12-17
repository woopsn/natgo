package stun

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// recordSender wraps handle to send the first source address the server sees
// on the returned channel. Retransmits are ignored.
func recordSender(handle func(Message, netip.AddrPort) []byte) (func(Message, netip.AddrPort) []byte, <-chan netip.AddrPort) {
	seen := make(chan netip.AddrPort, 1)
	return func(req Message, from netip.AddrPort) []byte {
		select {
		case seen <- from:
		default:
		}
		return handle(req, from)
	}, seen
}

// closeOnCleanup closes client when the test ends. GetBinding opens the
// client but leaves closing it to the caller.
func closeOnCleanup(t *testing.T, client Client) {
	t.Helper()
	t.Cleanup(func() { client.Close() })
}

// TestGetBindingUDP passes an unopened client: GetBinding opens it, as
// CheckBinding does.
func TestGetBindingUDP(t *testing.T) {
	handle, seen := recordSender(bindingSuccess)
	server := startServer(t, handle)
	client := &UDPClient{}
	closeOnCleanup(t, client)

	got, err := GetBinding(client, server)
	if err != nil {
		t.Fatalf("GetBinding: %v", err)
	}

	select {
	case want := <-seen:
		if got.Mapped != want {
			t.Errorf("Mapped = %v, want %v", got.Mapped, want)
		}
	case <-time.After(time.Second):
		t.Error("server received no request")
	}
	// The UDP socket is bound to 0.0.0.0, so only the port is meaningful.
	if client.Connection == nil {
		t.Fatal("client was not opened")
	}
	if want := client.Connection.LocalAddr().(*net.UDPAddr).AddrPort().Port(); got.Local.Port() != want {
		t.Errorf("Local port = %d, want %d", got.Local.Port(), want)
	}
	// On loopback there's no NAT, so the port is preserved.
	if got.Mapped.Port() != got.Local.Port() {
		t.Errorf("Mapped port %d != Local port %d", got.Mapped.Port(), got.Local.Port())
	}
}

func TestGetBindingTCP(t *testing.T) {
	server := startTCPServer(t, bindingSuccess)
	client := &TCPClient{Ti: time.Second} // LocalPort 0: an ephemeral port
	closeOnCleanup(t, client)

	got, err := GetBinding(client, server.Addr)
	if err != nil {
		t.Fatalf("GetBinding: %v", err)
	}

	if client.Connection == nil {
		t.Fatal("client was not opened")
	}
	want := client.Connection.LocalAddr().(*net.TCPAddr).AddrPort()
	if got.Local != want {
		t.Errorf("Local = %v, want %v", got.Local, want)
	}
	// On loopback there's no NAT, so the server sees our own end of the
	// connection.
	if got.Mapped != want {
		t.Errorf("Mapped = %v, want %v", got.Mapped, want)
	}
}

// TestGetBindingSharedUDPClient asks two servers through one client. Both
// requests must leave from the same socket, which the mapping test relies on.
func TestGetBindingSharedUDPClient(t *testing.T) {
	client := &UDPClient{}
	closeOnCleanup(t, client)

	var bindings []Binding
	for _, server := range []netip.AddrPort{startServer(t, bindingSuccess), startServer(t, bindingSuccess)} {
		b, err := GetBinding(client, server)
		if err != nil {
			t.Fatalf("GetBinding(%v): %v", server, err)
		}
		bindings = append(bindings, b)
	}

	if !bindings[0].Mapped.IsValid() {
		t.Fatalf("no Mapped address: %+v", bindings[0])
	}
	if bindings[0] != bindings[1] {
		t.Errorf("bindings differ: %+v and %+v", bindings[0], bindings[1])
	}
}

// TestGetBindingNoMappedAddress answers with a success response that has no
// XOR-MAPPED-ADDRESS. GetBinding must fail rather than return a zero Mapped
// address.
func TestGetBindingNoMappedAddress(t *testing.T) {
	server := startServer(t, func(req Message, from netip.AddrPort) []byte {
		resp := Message{Type: 0x0101, MagicCookie: 0x2112A442, TransactionID: req.TransactionID}
		return resp.Encode()
	})
	client := &UDPClient{RTO: 50 * time.Millisecond}
	closeOnCleanup(t, client)

	if b, err := GetBinding(client, server); err == nil {
		t.Errorf("GetBinding = %+v, want an error", b)
	}
}

// TestGetBindingErrorResponse answers with a Binding error response (class
// 0b11). Its contents can't be trusted as a binding, even if it carries an
// XOR-MAPPED-ADDRESS.
func TestGetBindingErrorResponse(t *testing.T) {
	server := startServer(t, func(req Message, from netip.AddrPort) []byte {
		resp := Message{Type: 0x0111, MagicCookie: 0x2112A442, TransactionID: req.TransactionID}
		resp.AppendAttribute(xorMappedAddress(from, req.TransactionID))
		return resp.Encode()
	})
	client := &UDPClient{RTO: 50 * time.Millisecond}
	closeOnCleanup(t, client)

	if b, err := GetBinding(client, server); err == nil {
		t.Errorf("GetBinding = %+v, want an error", b)
	}
}

func TestGetBindingNoResponse(t *testing.T) {
	t.Parallel()
	server := startServer(t, drop)
	client := &UDPClient{RTO: 5 * time.Millisecond}
	closeOnCleanup(t, client)

	if b, err := GetBinding(client, server); err == nil {
		t.Errorf("GetBinding = %+v, want an error", b)
	}
}

// TestGetBindingOpenFails points a TCP client at a port nobody listens on.
func TestGetBindingOpenFails(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	ln.Close()

	client := &TCPClient{Ti: time.Second}
	closeOnCleanup(t, client)

	if b, err := GetBinding(client, addr); err == nil {
		t.Errorf("GetBinding = %+v, want an error", b)
	}
}
