# natgo

A small Go tool to investigate NAT properties and behavior, checking

  - [x] whether ip:port mappings change depending on the destination
  - [] which unsolicited inbound packets does the NAT let through
  - [] whether there a carrier-grade NAT (RFC 6598, `100.64.0.0/10`) in the path

It uses STUN (RFC 5389) and the NAT behaviour discovery tests from RFC 5780.

## Usage

```sh
# Run a binding check with defaults
go run ./cmd/natgo

#
go run ./cmd/natgo -check binding -servers stun.example.com:3478
```
