package stun

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// tcpServer is a fake STUN server on a loopback TCP port.
type tcpServer struct {
	Addr netip.AddrPort
	// Closed receives once each time a client connection ends, whether the
	// client hung up or the server dropped it.
	Closed chan struct{}
}

// startTCPServer runs a fake STUN server on a loopback TCP port. Each request
// is read off the stream, decoded and passed to handle along with the
// client's address; handle returns the raw bytes to write back, or nil to
// send nothing. If a request fails to read or decode, the server closes that
// connection. The server stops when the test ends.
func startTCPServer(t *testing.T, handle func(req Message, from netip.AddrPort) []byte) *tcpServer {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	s := &tcpServer{
		Addr:   ln.Addr().(*net.TCPAddr).AddrPort(),
		Closed: make(chan struct{}, 16),
	}

	go func() {
		for {
			conn, err := ln.AcceptTCP()
			if err != nil {
				return // listener closed by cleanup
			}
			t.Cleanup(func() { conn.Close() })
			go s.serve(conn, handle)
		}
	}()

	return s
}

func (s *tcpServer) serve(conn *net.TCPConn, handle func(Message, netip.AddrPort) []byte) {
	defer func() {
		conn.Close()
		s.Closed <- struct{}{}
	}()
	from := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	for {
		header := make([]byte, 20)
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		h, err := DecodeHeader(header)
		if err != nil {
			return
		}
		body := make([]byte, h.Length)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		req, err := Decode(append(header, body...))
		if err != nil {
			return
		}
		if reply := handle(req, from); reply != nil {
			if _, err := conn.Write(reply); err != nil {
				return
			}
		}
	}
}

// openTCPClient connects a TCPClient to server and closes it when the test
// ends.
func openTCPClient(t *testing.T, server netip.AddrPort, ti time.Duration) *TCPClient {
	t.Helper()
	client := &TCPClient{Ti: ti}
	if err := client.Open(server); err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if client.Connection != nil {
			client.Close()
		}
	})
	return client
}

func TestTCPClient(t *testing.T) {
	server := startTCPServer(t, bindingSuccess)
	client := openTCPClient(t, server.Addr, 0)

	req := bindingRequest(server.Addr)
	resp, err := client.SendMessageAndReceive(req)
	if err != nil {
		t.Fatalf("SendMessageAndReceive: %v", err)
	}
	if resp.Peer != server.Addr {
		t.Errorf("response Peer = %v, want %v", resp.Peer, server.Addr)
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
	// end of the connection.
	if want := client.Connection.LocalAddr().(*net.TCPAddr).AddrPort(); got != want {
		t.Errorf("mapped address = %v, want %v", got, want)
	}
}

// TestTCPClientSequential runs two transactions over one connection. Each
// read must stop at the end of its own message, or the second would be
// misframed.
func TestTCPClientSequential(t *testing.T) {
	var n atomic.Int32
	server := startTCPServer(t, countRequests(&n, func(req Message, from netip.AddrPort) []byte {
		// Make the responses different lengths so misframing shows.
		resp := Message{Type: 0x0101, MagicCookie: 0x2112A442, TransactionID: req.TransactionID}
		if n.Load() == 1 {
			resp.AppendAttribute(Attribute{0x8022, []byte("first response")})
		}
		resp.AppendAttribute(xorMappedAddress(from, req.TransactionID))
		return resp.Encode()
	}))
	client := openTCPClient(t, server.Addr, time.Second)

	for i := range 2 {
		req := bindingRequest(server.Addr)
		resp, err := client.SendMessageAndReceive(req)
		if err != nil {
			t.Fatalf("transaction %d: SendMessageAndReceive: %v", i, err)
		}
		if resp.TransactionID != req.TransactionID {
			t.Errorf("transaction %d: transaction ID = % x, want % x", i, resp.TransactionID, req.TransactionID)
		}
	}
	if got := n.Load(); got != 2 {
		t.Errorf("server received %d requests, want 2", got)
	}
}

// TestTCPClientSplitResponse has the server write its response in pieces,
// split inside the header and inside the body. TCP is a byte stream, so the
// client must keep reading until it has the whole message.
func TestTCPClientSplitResponse(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	server := ln.Addr().(*net.TCPAddr).AddrPort()

	go func() {
		conn, err := ln.AcceptTCP()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetNoDelay(true)

		buf := make([]byte, 20)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		req, err := DecodeHeader(buf)
		if err != nil {
			return
		}
		reply := bindingSuccess(req, conn.RemoteAddr().(*net.TCPAddr).AddrPort())
		for _, chunk := range [][]byte{reply[:7], reply[7:26], reply[26:]} {
			conn.Write(chunk)
			time.Sleep(20 * time.Millisecond)
		}
		io.Copy(io.Discard, conn) // hold the connection open until the client closes
	}()

	client := openTCPClient(t, server, time.Second)
	req := bindingRequest(server)
	resp, err := client.SendMessageAndReceive(req)
	if err != nil {
		t.Fatalf("SendMessageAndReceive: %v", err)
	}
	if resp.TransactionID != req.TransactionID {
		t.Errorf("transaction ID = % x, want % x", resp.TransactionID, req.TransactionID)
	}
	if _, err := resp.MappedAddress(); err != nil {
		t.Errorf("MappedAddress: %v", err)
	}
}

// TestTCPClientNoResponse checks that the client gives up after Ti
// (rfc8489 6.2.2) and reports a timeout.
func TestTCPClientNoResponse(t *testing.T) {
	t.Parallel()
	server := startTCPServer(t, drop)
	client := openTCPClient(t, server.Addr, 50*time.Millisecond)

	start := time.Now()
	_, err := client.SendMessageAndReceive(bindingRequest(server.Addr))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("SendMessageAndReceive error = %v, want a deadline exceeded error", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("took %v to time out with Ti = 50ms", elapsed)
	}
}

// TestTCPClientServerHangsUp closes the connection instead of answering.
// The client should fail right away rather than wait for Ti.
func TestTCPClientServerHangsUp(t *testing.T) {
	t.Parallel()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	server := ln.Addr().(*net.TCPAddr).AddrPort()
	go func() {
		conn, err := ln.AcceptTCP()
		if err != nil {
			return
		}
		io.ReadFull(conn, make([]byte, 20))
		conn.Close()
	}()

	client := openTCPClient(t, server, 5*time.Second)
	start := time.Now()
	if _, err := client.SendMessageAndReceive(bindingRequest(server)); err == nil {
		t.Error("SendMessageAndReceive returned no error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("took %v to notice the server hung up", elapsed)
	}
}

func TestTCPClientMismatchedTransactionID(t *testing.T) {
	t.Parallel()
	server := startTCPServer(t, func(req Message, from netip.AddrPort) []byte {
		req.TransactionID[0] ^= 0xff
		return bindingSuccess(req, from)
	})
	client := openTCPClient(t, server.Addr, time.Second)
	if _, err := client.SendMessageAndReceive(bindingRequest(server.Addr)); err == nil {
		t.Error("SendMessageAndReceive accepted a response with the wrong transaction ID")
	}
}

// TestTCPClientInvalidResponse answers with a 20-byte header that has the
// wrong magic cookie. Over TCP there's no way to resync past a bad message,
// so the client should fail with ErrInvalidMessage.
func TestTCPClientInvalidResponse(t *testing.T) {
	t.Parallel()
	server := startTCPServer(t, func(Message, netip.AddrPort) []byte {
		return withByte(stunHeader(0), 7, 0x00)
	})
	client := openTCPClient(t, server.Addr, time.Second)
	_, err := client.SendMessageAndReceive(bindingRequest(server.Addr))
	if !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("SendMessageAndReceive error = %v, want ErrInvalidMessage", err)
	}
}

// TestTCPClientReopen opens the client against one server and then another,
// as CheckBinding does. The first connection must be closed, not leaked, and
// requests must go to the second server.
func TestTCPClientReopen(t *testing.T) {
	first := startTCPServer(t, bindingSuccess)
	second := startTCPServer(t, bindingSuccess)

	client := openTCPClient(t, first.Addr, time.Second)
	if err := client.Open(second.Addr); err != nil {
		t.Fatalf("Open(%v): %v", second.Addr, err)
	}

	select {
	case <-first.Closed:
	case <-time.After(time.Second):
		t.Error("connection to the first server was not closed")
	}

	resp, err := client.SendMessageAndReceive(bindingRequest(second.Addr))
	if err != nil {
		t.Fatalf("SendMessageAndReceive: %v", err)
	}
	if resp.Peer != second.Addr {
		t.Errorf("response Peer = %v, want %v", resp.Peer, second.Addr)
	}
}

func TestTCPClientDialFails(t *testing.T) {
	// Grab a free port, then close it so nothing is listening there.
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	ln.Close()

	var client TCPClient
	if err := client.Open(addr); err == nil {
		client.Close()
		t.Fatal("Open to a closed port returned no error")
	}
}

func TestTCPClientNotOpen(t *testing.T) {
	var client TCPClient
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
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("Close on an unopened client panicked: %v", r)
			}
		}()
		if err := client.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
}

// Check at compile time that both clients satisfy Client.
var (
	_ Client = (*UDPClient)(nil)
	_ Client = (*TCPClient)(nil)
)
