# Self-hosted relay

`keywire-relay` in Docker, behind Caddy, which obtains a TLS certificate.

```sh
cp .env.example .env   # set RELAY_DOMAIN
docker compose up -d
```

Open TCP 80 and 443 for Caddy and UDP 3478 for STUN. The relay keeps its
Noise key in the `relay` volume. Give devices `wss://RELAY_DOMAIN/` as a
relay; `https://RELAY_DOMAIN/healthz` answers once it is up.

Without Docker: `go install github.com/openvandra/keywire/go/cmd/keywire-relay@latest`
and run it with `-tls-cert` and `-tls-key`, or behind any proxy that passes
WebSocket upgrades through.

To advertise a pairing page, add `--discovery`, `--page`, and its http(s) URL
to the relay command in `compose.yaml`. Its origin is allowed automatically.
