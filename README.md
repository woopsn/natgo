# natgo

A small Go tool to investigate properties of your NAT. It uses STUN Binding requests to classify mapping behavior (RFCs 5389/8489, 4787).

## Usage

```sh
# Run a NAT probe with the defaults
go run ./cmd/natgo

# Probe over TCP instead of UDP
go run ./cmd/natgo -network tcp

# Use your own servers (requires at least two IPs, and two ports on one of them)
go run ./cmd/natgo -servers a.example.com:3478,a.example.com:3479,b.example.com:3478
```

| Flag       | Default                    | Meaning                          |
|------------|----------------------------|----------------------------------|
| `-network` | `udp`                      | Transport: `udp` or `tcp`        |
| `-servers` | depends on `-network`      | Comma-separated STUN `host:port` |

Example output:

```
stun.l.google.com:19302        74.125.250.129:19302                 203.0.113.7:49484
stun.cloudflare.com:53         162.159.207.0:53                     203.0.113.7:49484
stun.cloudflare.com:3478       162.159.207.0:3478                   203.0.113.7:49484
mapping: endpoint-independent
```
