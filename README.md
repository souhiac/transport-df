# Souhi Transport for Dragonfly

`transport-df` is the Dragonfly backend for Souhi's shared Transport v2 protocol. It replaces the RakNet path between WaterdogPE and Dragonfly with an authenticated, encrypted TCP connection and hands Bedrock batches to Dragonfly's normal session loop through its public `server.Listener` and `session.Conn` interfaces. Dragonfly is not forked or patched.

> The protocol is shared with [`transport-wd`](https://github.com/souhiac/transport-wd), [`transport-pm`](https://github.com/souhiac/transport-pm), [`transport-pnx`](https://github.com/souhiac/transport-pnx) and [`transport-nk`](https://github.com/souhiac/transport-nk). Configure the same secret on WaterdogPE and on this backend.

## Compatibility

| Component | Version |
|---|---|
| Go | 1.27.3 (`go` directive in `go.mod`) |
| Dragonfly | `v0.11.7-0.20261107232451-0f9a3a573626` (upstream commit `0f9a3a5736267db60bf46e92d408f81be1de9a64`) |
| Gophertunnel | `v1.63.0`, Bedrock protocol 2225 / client version 1.26.60 |

## Architecture

```mermaid
flowchart LR
    C[Bedrock client] --> W[WaterdogPE<br/>transport-wd]
    W <-->|TCP + encrypted Transport v2| T[transport-df<br/>server.Listener]
    T --> N[transport.Conn<br/>session.Conn]
    N --> S[Dragonfly session loop]
```

```mermaid
sequenceDiagram
    participant W as WaterdogPE
    participant L as Transport Listener
    participant C as transport.Conn
    participant D as Dragonfly session
    W->>L: TCP connect
    W->>L: HandshakePacket(v2, nonce, HMAC proof)
    L-->>W: HandshakeResponsePacket(v2, nonces, HMAC proof)
    Note over W,L: Derive directional ChaCha20-Poly1305 keys
    W->>L: Encrypted LoginPacket
    L->>C: Validate metadata, create connection
    C->>D: Accept() returns session.Conn
    D->>C: StartGameContext (resource packs, spawn)
    W->>C: Encrypted ForwardPacket(Bedrock batch)
    C->>D: Decoded packets via ReadPacket
    D-->>C: WritePacket
    C-->>W: Encrypted ForwardPacket
```

Each forwarded connection has its own encryption state, player address and `Conn`. Dragonfly owns sessions and world transactions; the adapter only implements `session.Conn`, and packet handling stays in Dragonfly's session loop. `StartGameContext` performs the Bedrock resource-pack and initial spawn exchange before regular packet handling begins.

The listener accepts only authenticated Transport peers. Do not expose it to Bedrock clients, and keep it on a private interface behind a firewall.

### Identity

Login metadata is parsed into gophertunnel's `login.IdentityData` and `login.ClientData`. The player UUID uses the same deterministic `pocket-auth-1-xuid:` derivation as `transport-pm`. The adapter rejects a missing XUID or a Bedrock protocol that differs from the linked gophertunnel protocol.

## Transport v2 protocol

| ID | Packet | Direction | Payload |
|---:|---|---|---|
| `0x01` | `LoginPacket` | WaterdogPE → Dragonfly | Player IP and port, protocol, metadata version, XUID, username and compressed client data |
| `0x02` | `DisconnectPacket` | Both | UTF-8 reason |
| `0x03` | `ForwardPacket` | Both | One Bedrock batch |
| `0x04` | `HandshakePacket` | WaterdogPE → Dragonfly | Version, capabilities, 16-byte nonce and HMAC-SHA-256 proof |
| `0x05` | `LatencyPacket` | Both | Timestamp and latency values |
| `0x08` | `HandshakeResponsePacket` | Dragonfly → WaterdogPE | Version, capabilities, both nonces and HMAC-SHA-256 proof |

The handshake authenticates both peers before login metadata is accepted. HKDF-SHA-256 derives separate keys for each direction. ChaCha20-Poly1305 authenticates every frame with a direction-bound sequence number; the shared secret is never sent over TCP. A frame with a wrong direction, sequence or tag closes the connection.

## Compression

`ForwardPacket` carries a Bedrock batch decoded and encoded with gophertunnel's packet encoder, decoder and registry. Incoming batches may use raw DEFLATE (`0x00`), Zstandard (`0xfe`) or no compression (`0xff`). The `compression` setting selects the format of batches sent to WaterdogPE: `zlib` (raw DEFLATE), `zstd` or `none`. Waterdog and Dragonfly must use compatible settings.

## Configuration

Copy [`transport.example.toml`](transport.example.toml) to `transport.toml`, or point `TRANSPORT_CONFIG` at another file:

```toml
address = "127.0.0.1:19133"
secret-env = "SOUHI_TRANSPORT_SECRET"
handshake-timeout-seconds = 5
spawn-timeout-seconds = 60
max-frame-bytes = 2097152
max-client-data-bytes = 2097152
max-packets-per-second = 750
compression = "zlib" # zlib (raw DEFLATE), zstd, none
```

The file holds no secret: `secret-env` names the environment variable that contains the shared key. Use a randomly generated key, configure it identically in WaterdogPE, and never commit or log it. The launcher exits if the variable is empty.

Dragonfly's own settings are read from `config.toml` (or `DRAGONFLY_CONFIG`); a default file is written on first run. The public RakNet listener is disabled, so players enter only through the Transport TCP listener.

## Installation

1. Build the `transport-df` binary as described below.
2. Copy `transport.example.toml` to `transport.toml` and keep `address` on localhost or a private interface.
3. Export the shared secret and start the backend:

   ```powershell
   $env:SOUHI_TRANSPORT_SECRET = "replace-with-the-shared-secret"
   .\transport-df.exe
   ```

4. Add the backend to WaterdogPE's Transport configuration as a TCP server with the same address and secret.

## Build and tests

Requirement: the Go version in `go.mod`.

```powershell
go build ./cmd/transport-df
go test ./...
go test -race ./...
go vet ./...
```

Format Go sources with `gofmt`. GitHub Actions checks formatting and runs these build and test commands on pushes and pull requests to `main`, then uploads the binary as an artifact. The tests cover frame fragmentation and limits, handshake authentication, cipher direction and tampering, the TCP listener, login metadata and UUID mapping, batch codecs in all three compression modes, the zstd output limit, and the spawn state machine.

## Validation

- Unit tests and the in-process TCP listener tests pass.
- An isolated Dragonfly server starts with the Transport TCP listener.
- Not yet verified: a WaterdogPE connection through this backend, and live gameplay.

## Releases

GitHub Actions runs `go test`, `go test -race`, `go vet` and `go build` on pushes and pull requests to `main`, then uploads `dist/transport-df` as a build artifact. Pushing a `v*` tag triggers a separate release workflow that tests, builds and attaches `transport-df` to the GitHub release.

## License

MIT. See [LICENSE](LICENSE).
