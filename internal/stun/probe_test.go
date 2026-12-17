package stun

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// A natPolicy acts out a NAT: given the server a request went to, it returns
// the mapped address that server would see.
type natPolicy func(server netip.AddrPort) netip.AddrPort

var natIP = netip.MustParseAddr("203.0.113.1")

// Endpoint-independent: one mapping for every destination.
func eimNAT(netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(natIP, 40000)
}

// Address-dependent: a new mapping for each destination IP.
func admNAT(server netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(natIP, 40000+uint16(server.Addr().As4()[3]))
}

// Address and port-dependent: a new mapping for each destination ip:port.
func apdmNAT(server netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(natIP, server.Port())
}

// startNATServer runs a fake STUN server on ip that reports nat(server) as
// the client's address. The server stops when the test ends.
func startNATServer(t *testing.T, ip string, nat natPolicy) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 0)))
	if err != nil {
		t.Fatalf("listen on %s: %v", ip, err)
	}
	t.Cleanup(func() { conn.Close() })
	self := conn.LocalAddr().(*net.UDPAddr).AddrPort()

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
			resp := Message{Type: BindingResponse, MagicCookie: magicCookie, TransactionID: req.TransactionID}
			resp.AppendAttribute(xorMappedAddress(nat(self), req.TransactionID))
			conn.WriteToUDPAddrPort(resp.Encode(), from)
		}
	}()

	return self
}

var mappingNames = map[Mapping]string{
	UnknownMapping: "UnknownMapping",
	EIMapping:      "EIMapping",
	ADMapping:      "ADMapping",
	APDMapping:     "APDMapping",
}

func TestProbe(t *testing.T) {
	// Server layouts, as the IPs they listen on. Repeating an IP puts a second
	// server on it, on another port.
	var (
		twoIPs        = []string{"127.0.0.1", "127.0.0.2"}
		oneIPTwoPorts = []string{"127.0.0.1", "127.0.0.1"}
		both          = []string{"127.0.0.1", "127.0.0.1", "127.0.0.2"}
	)

	tests := []struct {
		name    string
		nat     natPolicy
		servers []string
		want    Mapping
	}{
		{"EIM, two IPs", eimNAT, twoIPs, EIMapping},
		{"EIM, both", eimNAT, both, EIMapping},
		{"ADM, both", admNAT, both, ADMapping},
		{"APDM, both", apdmNAT, both, APDMapping},
		{"APDM, one IP two ports", apdmNAT, oneIPTwoPorts, APDMapping},

		// Without a second port on one IP, a mapping that changes with the
		// destination could be ADM or APDM.
		{"ADM, two IPs", admNAT, twoIPs, UnknownMapping},
		{"APDM, two IPs", apdmNAT, twoIPs, UnknownMapping},

		// Without a second IP, a mapping that stays the same could be EIM or
		// ADM.
		{"EIM, one IP two ports", eimNAT, oneIPTwoPorts, UnknownMapping},
		{"ADM, one IP two ports", admNAT, oneIPTwoPorts, UnknownMapping},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var servers []netip.AddrPort
			for _, ip := range tt.servers {
				servers = append(servers, startNATServer(t, ip, tt.nat))
			}
			client := &UDPClient{RTO: 50 * time.Millisecond}
			closeOnCleanup(t, client)

			got, err := probeAndClassify(client, servers)
			if err != nil {
				t.Fatalf("probeAndClassify: %v", err)
			}
			if got != tt.want {
				t.Errorf("probeAndClassify = %s, want %s", mappingNames[got], mappingNames[tt.want])
			}
		})
	}
}

func TestProbeOneServer(t *testing.T) {
	server := startNATServer(t, "127.0.0.1", eimNAT)
	client := &UDPClient{RTO: 50 * time.Millisecond}
	closeOnCleanup(t, client)

	if got, err := probeAndClassify(client, []netip.AddrPort{server}); err == nil {
		t.Errorf("probeAndClassify = %s, want an error", mappingNames[got])
	}
}

// TestProbeDuplicateServer lists one server twice. That is only one
// destination, so it must not be reported as EIM.
func TestProbeDuplicateServer(t *testing.T) {
	server := startNATServer(t, "127.0.0.1", eimNAT)
	client := &UDPClient{RTO: 50 * time.Millisecond}
	closeOnCleanup(t, client)

	got, err := probeAndClassify(client, []netip.AddrPort{server, server})
	if err == nil && got != UnknownMapping {
		t.Errorf("probeAndClassify = %s, want an error or UnknownMapping", mappingNames[got])
	}
}

// TestProbeServerFails has one server that never answers. The probe
// can't classify with a binding missing, so it must fail.
func TestProbeServerFails(t *testing.T) {
	t.Parallel()
	servers := []netip.AddrPort{startNATServer(t, "127.0.0.1", eimNAT), startServer(t, drop)}
	client := &UDPClient{RTO: 5 * time.Millisecond}
	closeOnCleanup(t, client)

	if got, err := probeAndClassify(client, servers); err == nil {
		t.Errorf("probeAndClassify = %s, want an error", mappingNames[got])
	}
}

// probeAndClassify runs Probe and then ClassifyProbe on its result, as main
// does.
func probeAndClassify(client Client, servers []netip.AddrPort) (Mapping, error) {
	probe, err := Probe(client, servers)
	if err != nil {
		return UnknownMapping, err
	}
	return ClassifyProbe(probe)
}
