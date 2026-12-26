# Souhi Transport for Dragonfly

`transport-df` is the Dragonfly backend for Souhi's shared Transport v2 protocol. It replaces the RakNet path between WaterdogPE and Dragonfly with an authenticated, encrypted TCP connection and hands Bedrock batches to Dragonfly's normal session loop through its public `server.Listener` and `session.Conn` interfaces. Dragonfly is not forked or patched.

> The protocol is shared with [`transport-wd`](https://github.com/souhiac/transport-wd), [`transport-pm`](https://github.com/souhiac/transport-pm), [`transport-pnx`](https://github.com/souhiac/transport-pnx) and [`transport-nk`](https://github.com/souhiac/transport-nk). Configure the same secret on WaterdogPE and on this backend.

## Compatibility

| Component | Version |
|---|---|
| Go | 1.27.3 (`go` directive in `go.mod`) |
| Dragonfly | [`v0.11.7-0.20261223100116-0c07324ab0b8`](https://github.com/df-mc/dragonfly/commit/0c07324ab0b81a36fd4db54c55d3ed72ebc403cb) |
| Gophertunnel | `v1.64.0`, Bedrock protocol 2259 / client version 1.26.70 |

Each binary speaks one Bedrock protocol. The optional [2225 module file](compat/2225.mod)
pins Dragonfly `0f9a3a573626` and gophertunnel `v1.63.0` for Bedrock 1.26.60.
Run separate listeners on different ports when serving both client versions.

```sh
go test "-modfile=compat/2225.mod" ./...
go build "-modfile=compat/2225.mod" -o transport-df-2225 ./cmd/transport-df
```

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

Each forwarded connection has its own encryption state, player address and `Conn`. Dragonfly owns sessions and world transactions. Waterdog filters client pack replies on Transport, so the backend sends the pack bootstrap and proceeds to `StartGame` immediately. Host any required resource packs on Waterdog. The backend still waits for the chunk radius and local player initialisation.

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

`ForwardPacket` starts with exactly one compression byte. Transport has already framed the batch, so it has no additional RakNet header. The accepted formats are raw DEFLATE (`0x00`), Zstandard (`0xfe`) and uncompressed (`0xff`). The `compression` setting selects the outbound format. Both endpoints must support it.

Keep the default `zlib` for older or mixed Transport installations. Selecting
`zstd` for backend replies requires Transport-WD with inbound Zstandard support
and `use-zstd: true`. The updated proxy limits decoded Zstandard batches to
2 MiB and recompresses the result for each Bedrock client.

## Configuration

Copy [`transport.example.toml`](transport.example.toml) to `transport.toml`, or point `TRANSPORT_CONFIG` at another file:

```toml
address = "127.0.0.1:19133"
secret-env = "SOUHI_TRANSPORT_SECRET"
enable-souhi = false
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

## Souhi-DF

Set `enable-souhi = true` only behind WaterdogPE with Souhi and Transport installed.
Omitting the setting keeps the Transport-only behaviour. The launcher includes
the [Souhi-DF package](https://github.com/souhiac/souhi-df). No separate plugin loader is required.

For a custom Dragonfly server, use the same bridge instance when opening the
Transport listener and attaching players inside `Server.Accept`.

```go
var bridge souhidf.Bridge
conf.Listeners = []func(server.Config) (server.Listener, error){
    bridge.Wrap(transport.ListenerFunc(listenerConfig)),
}
srv := conf.New()
srv.Listen()
for p := range srv.Accept() {
    if !bridge.Attach(p) {
        p.Disconnect("Souhi connection unavailable.")
    }
}
```

Import `github.com/souhiac/souhi-df` as `souhidf`.
The default grant list is empty. A host that resolves staff permissions can
pass those names to `bridge.Attach(p, grants...)` on join. The bridge never
replaces the game's player handler or installs global packet definitions.

The companion uses the eight Souhi IDs from `0x1f8` through `0x1ff`.
It handles hotbar selection, attacks, entity interactions, main-hand use,
block use and release. A processed result confirms dispatch to Dragonfly.
The game's event handlers can still cancel the action. Unsupported offhand
actions are rejected and inventory is refreshed. Ground state stays under
Dragonfly's control. Block and sub-chunk recovery only reads watched terrain.
World changes require a matching ready exchange within 20 seconds.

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

- [Souhi-DF's codec tests](https://github.com/souhiac/souhi-df/blob/main/protocol_test.go)
  use the same byte fixtures as SouhiPM and SouhiPNX.
- `go test -run TestSouhiDragonflySession -v ./transport` launches a Dragonfly
  server with a temporary loopback Transport peer. It checks spawn, inventory,
  all six actions, block and sub-chunk refresh, rotation after teleportation,
  a switch between two Overworlds and a switch to the Nether. Both switches
  check the order of the world announcement, native updates and ready response.
- The automated peer is a test fixture. A complete WaterdogPE session with an
  authenticated retail client still needs an in-game check.

## Releases

Download a launcher and `transport.example.toml` from the [release page](https://github.com/souhiac/transport-df/releases).
Check both files against `SHA256SUMS.txt`. On Linux, make the launcher executable.
The release also includes `LICENSE` and `THIRD_PARTY_NOTICES.txt`.

| Bedrock protocol | Linux amd64 | Windows amd64 |
|---|---|---|
| 2259 (1.26.70) | `transport-df` | `transport-df.exe` |
| 2225 (1.26.60) | `transport-df-2225` | `transport-df-2225.exe` |

Copy the example to `transport.toml` and configure the shared key as described above.
Each launcher includes [Souhi-DF](https://github.com/souhiac/souhi-df).
Set `enable-souhi = true` only when the proxy runs Souhi.

## License

MIT. See [LICENSE](LICENSE).
