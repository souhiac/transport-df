# Souhi Transport for Dragonfly

Dragonfly backend for the shared Souhi Transport v2 TCP protocol. It uses Dragonfly's public `server.Listener` and `session.Conn` interfaces; Dragonfly itself is not forked or patched.

## Compatibility

- Dragonfly API: upstream commit `0f9a3a5736267db60bf46e92d408f81be1de9a64` (version `v0.11.7-0.20261107232451`), Go 1.27 toolchain used for this checkout.
- Gophertunnel: v1.63.0, Bedrock protocol 2225 / client version 1.26.60.
- Transport wire format: the shared v2 implementation used by `transport-wd` and `transport-pm`.

The listener only accepts authenticated TCP Transport peers. Do not expose it directly to Bedrock clients. Configure the same secret in Waterdog and this backend; never commit or log it.

## Build and run

```powershell
go build ./cmd/transport-df
Copy-Item transport.example.toml transport.toml
$env:SOUHI_TRANSPORT_SECRET = "replace-with-the-shared-secret"
go run ./cmd/transport-df
```

The launcher reads `transport.toml` (or `TRANSPORT_CONFIG`) and Dragonfly's `config.toml` (or `DRAGONFLY_CONFIG`). Dragonfly's default config is written on first run. Its public RakNet listener is disabled: players enter through the configured Transport TCP listener. Keep that listener private and use firewall rules as an additional boundary.

`compression` controls batches sent to Waterdog. Incoming batches support raw DEFLATE (`0x00`), Zstandard (`0xfe`) and uncompressed (`0xff`), using gophertunnel's packet encoder/decoder and packet registry.

## Wire and identity behavior

The adapter implements the shared v2 framed handshake, HMAC authentication, HKDF-derived ChaCha20-Poly1305 directions, sequence validation, Login metadata parsing, and forwarded Bedrock batches. Login `ClientData` JSON is preserved through gophertunnel's `login.ClientData`; player identity uses the same deterministic `pocket-auth-1-xuid:` UUID derivation as `transport-pm`. It rejects missing XUIDs and Bedrock protocol versions that do not match the linked gophertunnel protocol.

Dragonfly owns sessions and world transactions. The adapter implements `session.Conn`; packet handling remains in Dragonfly's session loop, which schedules world/player work on the owning world. The connection performs the Bedrock resource-pack and initial spawn exchanges before regular packet handling.

## Configuration

See [`transport.example.toml`](transport.example.toml). The secret is read only from the named environment variable. Use a randomly generated shared key configured consistently in Waterdog and the backend.

## Checks

`go test ./...`, `go test -race ./...`, `go vet ./...`, and `go build ./cmd/transport-df` cover protocol primitives, framing, handshake authentication, cipher tampering/direction, metadata and UUID mapping, batch codecs, and spawn-state behavior. A successful build or unit test does not establish live Waterdog interoperability or successful gameplay; consult release notes for the checks actually run for each build.

## License

MIT. See [LICENSE](LICENSE).
