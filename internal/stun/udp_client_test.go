package stun

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// startServer runs a fake STUN server on a loopback UDP port and returns its
// address. Each request is decoded and passed to handle along with the
// sender's address; handle returns the raw reply, or nil to drop the request.
// Packets that fail to decode are dropped. The server stops when the test
// ends.
func startServer(t *testing.T, handle func(req Message, from netip.AddrPort) []byte) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return // conn closed by cleanup
			}
			req, err := Decode(buf[:n])
			if err != nil {
				continue
			}
			if reply := handle(req, from); reply != nil {
				conn.WriteToUDPAddrPort(reply, from)
			}
		}
	}()

	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// bindingSuccess is a handler that answers like a real STUN server: a Binding
// success response carrying the sender's address as XOR-MAPPED-ADDRESS.
func bindingSuccess(req Message, from netip.AddrPort) []byte {
	resp := Message{Type: 0x0101, MagicCookie: 0x2112A442, TransactionID: req.TransactionID}
	resp.AppendAttribute(xorMappedAddress(from, req.TransactionID))
	return resp.Encode()
}

// xorMappedAddress encodes addr as an XOR-MAPPED-ADDRESS attribute, the
// inverse of MappedAddress.
func xorMappedAddress(addr netip.AddrPort, id [12]byte) Attribute {
	key := append([]byte{0x21, 0x12, 0xA4, 0x42}, id[:]...)
	ip := addr.Addr().Unmap().AsSlice()

	family := byte(0x01)
	if len(ip) == 16 {
		family = 0x02
	}

	v := []byte{0x00, family}
	v = binary.BigEndian.AppendUint16(v, addr.Port()^0x2112)
	for i, b := range ip {
		v = append(v, b^key[i])
	}
	return Attribute{0x0020, v}
}

// openClient opens a UDPClient and closes it when the test ends. The UDP
// socket is unconnected, so Open ignores its address.
func openClient(t *testing.T, rto time.Duration) *UDPClient {
	t.Helper()
	client := &UDPClient{RTO: rto}
	if err := client.Open(netip.AddrPort{}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// countRequests wraps handle to count the requests the server receives.
func countRequests(n *atomic.Int32, handle func(Message, netip.AddrPort) []byte) func(Message, netip.AddrPort) []byte {
	return func(req Message, from netip.AddrPort) []byte {
		n.Add(1)
		return handle(req, from)
	}
}

// bindingRequest returns a new Binding request addressed to peer.
func bindingRequest(peer netip.AddrPort) Message {
	m := NewBindingRequest()
	m.Peer = peer
	return m
}

func drop(Message, netip.AddrPort) []byte { return nil }

func TestUDPClient(t *testing.T) {
	// The server sees the client's real source address, so record it to check
	// against what the response reports.
	seen := make(chan netip.AddrPort, 1)
	server := startServer(t, func(req Message, from netip.AddrPort) []byte {
		select {
		case seen <- from:
		default: // a retransmit; the first address is the one we want
		}
		return bindingSuccess(req, from)
	})

	client := openClient(t, 0) // default RTO
	req := bindingRequest(server)
	resp, err := client.SendMessageAndReceive(req)
	if err != nil {
		t.Fatalf("SendMessageAndReceive: %v", err)
	}
	if resp.Peer != server {
		t.Errorf("response Peer = %v, want %v", resp.Peer, server)
	}
	if resp.Type != 0x0101 {
		t.Errorf("response type = %#06x, want 0x0101", resp.Type)
	}
	if resp.TransactionID != req.TransactionID {
		t.Errorf("transaction ID = % x, want % x", resp.TransactionID, req.TransactionID)
	}

	got, err := resp.MappedAddress()
	if err != nil {
		t.Fatalf("MappedAddress: %v", err)
	}
	// On loopback there's no NAT, so the mapped address is the client's own
	// socket.
	if want := <-seen; got != want {
		t.Errorf("mapped address = %v, want %v", got, want)
	}
}

// TestUDPClientSendReceive drives SendMessage and ReceiveMessage directly:
// the request goes to message.Peer, and the response's Peer is set to the
// address it came from.
func TestUDPClientSendReceive(t *testing.T) {
	server := startServer(t, bindingSuccess)
	client := openClient(t, 0)
	client.Connection.SetReadDeadline(time.Now().Add(2 * time.Second))

	req := bindingRequest(server)
	if err := client.SendMessage(req); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	resp, err := client.ReceiveMessage()
	if err != nil {
		t.Fatalf("ReceiveMessage: %v", err)
	}
	if resp.Peer != server {
		t.Errorf("response Peer = %v, want %v", resp.Peer, server)
	}
	if resp.TransactionID != req.TransactionID {
		t.Errorf("transaction ID = % x, want % x", resp.TransactionID, req.TransactionID)
	}
}

// TestUDPClientNoPeer checks that sending a message with no Peer fails
// rather than going somewhere unexpected.
func TestUDPClientNoPeer(t *testing.T) {
	client := openClient(t, 0)
	if err := client.SendMessage(NewBindingRequest()); err == nil {
		t.Error("SendMessage with zero Peer returned no error")
	}
}

// TestUDPClientSharedSocket checks that one client talks to every server from
// the same local socket, which the mapping check relies on.
func TestUDPClientSharedSocket(t *testing.T) {
	client := openClient(t, 0)
	var mapped []netip.AddrPort
	for _, server := range []netip.AddrPort{startServer(t, bindingSuccess), startServer(t, bindingSuccess)} {
		req := bindingRequest(server)
		resp, err := client.SendMessageAndReceive(req)
		if err != nil {
			t.Fatalf("SendMessageAndReceive(%v): %v", server, err)
		}
		addr, err := resp.MappedAddress()
		if err != nil {
			t.Fatalf("MappedAddress: %v", err)
		}
		mapped = append(mapped, addr)
	}
	if mapped[0] != mapped[1] {
		t.Errorf("servers saw different source addresses: %v and %v", mapped[0], mapped[1])
	}
}

// TestUDPClientRetransmit drops the first two requests; the client should
// retransmit and succeed on the third.
func TestUDPClientRetransmit(t *testing.T) {
	t.Parallel()
	var n atomic.Int32
	server := startServer(t, countRequests(&n, func(req Message, from netip.AddrPort) []byte {
		if n.Load() <= 2 {
			return nil
		}
		return bindingSuccess(req, from)
	}))

	client := openClient(t, 50*time.Millisecond)
	req := bindingRequest(server)
	resp, err := client.SendMessageAndReceive(req)
	if err != nil {
		t.Fatalf("SendMessageAndReceive: %v", err)
	}
	if resp.TransactionID != req.TransactionID {
		t.Errorf("transaction ID = % x, want % x", resp.TransactionID, req.TransactionID)
	}
	if got := n.Load(); got != 3 {
		t.Errorf("server received %d requests, want 3", got)
	}
}

// TestUDPClientNoResponse checks that the client gives up after Rc = 7
// transmissions (rfc8489 6.2.1).
func TestUDPClientNoResponse(t *testing.T) {
	t.Parallel()
	var n atomic.Int32
	server := startServer(t, countRequests(&n, drop))

	// Waits total 5+10+20+40+80+160ms between sends, then 16x5ms after the
	// last: 395ms.
	client := openClient(t, 5*time.Millisecond)
	if _, err := client.SendMessageAndReceive(bindingRequest(server)); err == nil {
		t.Error("SendMessageAndReceive returned no error")
	}
	if got := n.Load(); got != 7 {
		t.Errorf("server received %d requests, want 7", got)
	}
}

// TestUDPClientMismatchedTransactionID answers the first request with the
// wrong transaction ID. The client must not accept that response; it should
// end up with the correct one from the retransmit.
func TestUDPClientMismatchedTransactionID(t *testing.T) {
	t.Parallel()
	var n atomic.Int32
	server := startServer(t, countRequests(&n, func(req Message, from netip.AddrPort) []byte {
		if n.Load() == 1 {
			req.TransactionID[0] ^= 0xff
		}
		return bindingSuccess(req, from)
	}))

	client := openClient(t, 50*time.Millisecond)
	req := bindingRequest(server)
	resp, err := client.SendMessageAndReceive(req)
	if err != nil {
		t.Fatalf("SendMessageAndReceive: %v", err)
	}
	if resp.TransactionID != req.TransactionID {
		t.Errorf("accepted response with transaction ID % x, want % x", resp.TransactionID, req.TransactionID)
	}
}

// TestUDPClientGarbageResponse sends a packet that isn't STUN, from another
// socket, just ahead of the real response. The client should discard it and
// accept the real response without retransmitting (rfc8489 6.3).
func TestUDPClientGarbageResponse(t *testing.T) {
	t.Parallel()
	stray, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { stray.Close() })

	var n atomic.Int32
	server := startServer(t, countRequests(&n, func(req Message, from netip.AddrPort) []byte {
		stray.WriteToUDPAddrPort([]byte("hello"), from)
		return bindingSuccess(req, from)
	}))

	client := openClient(t, 0)
	req := bindingRequest(server)
	resp, err := client.SendMessageAndReceive(req)
	if err != nil {
		t.Fatalf("SendMessageAndReceive: %v", err)
	}
	if resp.Peer != server {
		t.Errorf("response Peer = %v, want %v", resp.Peer, server)
	}
	if got := n.Load(); got != 1 {
		t.Errorf("server received %d requests, want 1", got)
	}
}

// TestUDPClientOnlyGarbage answers every request with a packet that isn't
// STUN. The client should keep discarding them and give up after Rc = 7
// transmissions, as if there were no response.
func TestUDPClientOnlyGarbage(t *testing.T) {
	t.Parallel()
	var n atomic.Int32
	server := startServer(t, countRequests(&n, func(Message, netip.AddrPort) []byte { return []byte("hello") }))

	client := openClient(t, 5*time.Millisecond)
	if _, err := client.SendMessageAndReceive(bindingRequest(server)); err == nil {
		t.Error("SendMessageAndReceive returned no error")
	}
	if got := n.Load(); got != 7 {
		t.Errorf("server received %d requests, want 7", got)
	}
}

func TestUDPClientNotOpen(t *testing.T) {
	var client UDPClient
	server := netip.MustParseAddrPort("127.0.0.1:3478")
	if err := client.SendMessage(bindingRequest(server)); err == nil {
		t.Error("SendMessage returned no error")
	}
	if _, err := client.ReceiveMessage(); err == nil {
		t.Error("ReceiveMessage returned no error")
	}
	if _, err := client.SendMessageAndReceive(bindingRequest(server)); err == nil {
		t.Error("SendMessageAndReceive returned no error")
	}
	if err := client.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}
