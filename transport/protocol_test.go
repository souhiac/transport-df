package transport

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sandertv/gophertunnel/minecraft"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

func TestFrameFragmentationAndLimit(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	go func() {
		_, _ = right.Write([]byte{0, 0})
		time.Sleep(time.Millisecond)
		_, _ = right.Write([]byte{0, 3, 'a', 'b', 'c'})
	}()
	b, err := readFrame(bufio.NewReader(left), 3)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "abc" {
		t.Fatalf("frame=%q", b)
	}
	if _, err = readFrame(bufio.NewReader(bytes.NewReader([]byte{0, 0, 0, 4})), 3); err != errFrameSize {
		t.Fatalf("want size error, got %v", err)
	}
	var out bytes.Buffer
	if err := writeFrame(&out, []byte("abc"), 3); err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(out.Bytes()[:4]); got != 3 {
		t.Fatalf("length=%d", got)
	}
}

func TestHandshakeProofAndTransportCipher(t *testing.T) {
	secret := "unit-test-fake-secret"
	clientNonce := bytes.Repeat([]byte{1}, 16)
	serverNonce := bytes.Repeat([]byte{2}, 16)
	clientToServer, serverToClient := deriveKeys(secret, clientNonce, serverNonce)
	client := &cipherDirection{key: clientToServer, direction: 0}
	server := &cipherDirection{key: clientToServer, direction: 0}
	plain := packetBytes(ForwardPacketID, []byte("batch"))
	frame, err := encryptFrame(client, plain)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decryptFrame(server, frame)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %x, want %x", got, plain)
	}
	server = &cipherDirection{key: serverToClient, direction: 1}
	if _, err = decryptFrame(server, frame); err == nil {
		t.Fatal("wrong direction/key authenticated")
	}
	client = &cipherDirection{key: clientToServer, direction: 0}
	frame, err = encryptFrame(client, plain)
	if err != nil {
		t.Fatal(err)
	}
	frame[len(frame)-1] ^= 1
	server = &cipherDirection{key: clientToServer, direction: 0}
	if _, err = decryptFrame(server, frame); err == nil {
		t.Fatal("tampered frame authenticated")
	}
	proof := handshakeProof(secret, "client", ProtocolVersion, CapabilityEncryption, clientNonce)
	if equalProof(proof, handshakeProof("wrong", "client", ProtocolVersion, CapabilityEncryption, clientNonce)) {
		t.Fatal("wrong secret proof matched")
	}
}

func TestPMUUIDRule(t *testing.T) {
	if got, want := UUIDFromXUID("253542493219").String(), "b1c978dc-338b-3c0f-b8df-190516df9749"; got != want {
		t.Fatalf("uuid=%s want %s", got, want)
	}
}

func TestTransportHandshakeAuthenticatesBeforeLogin(t *testing.T) {
	cfg, err := (Config{Secret: "unit-test-fake-secret"}).withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	l := &Listener{cfg: cfg}
	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()
	result := make(chan *Conn, 1)
	errResult := make(chan error, 1)
	go func() {
		c, e := l.authenticate(serverSide)
		if e != nil {
			errResult <- e
			return
		}
		result <- c
	}()
	loginTestPeer(t, clientSide, cfg)
	select {
	case c := <-result:
		defer c.Close()
		if c.IdentityData().Identity != UUIDFromXUID("253542493219").String() {
			t.Fatalf("identity=%s", c.IdentityData().Identity)
		}
	case err := <-errResult:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("handshake timed out")
	}
}

type testPeer struct {
	net.Conn
	reader           *bufio.Reader
	sender, receiver *cipherDirection
	pool             packet.Pool
	seen             map[uint32]int
}

func loginTestPeer(t *testing.T, clientSide net.Conn, cfg Config) *testPeer {
	t.Helper()
	reader := bufio.NewReader(clientSide)
	clientNonce := bytes.Repeat([]byte{9}, 16)
	handshake := []byte{ProtocolVersion, CapabilityEncryption}
	handshake = append(handshake, clientNonce...)
	handshake = append(handshake, handshakeProof(cfg.Secret, "client", ProtocolVersion, CapabilityEncryption, clientNonce)...)
	if err := writeFrame(clientSide, packetBytes(HandshakePacketID, handshake), cfg.MaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	response, err := readFrame(reader, cfg.MaxFrameBytes)
	if err != nil {
		t.Fatal(err)
	}
	id, p, err := readPacketID(response)
	if err != nil {
		t.Fatal(err)
	}
	if id != HandshakeResponsePacketID || len(p) != 66 {
		t.Fatalf("handshake response id=%x length=%d", id, len(p))
	}
	if p[0] != ProtocolVersion || p[1]&CapabilityEncryption == 0 || !bytes.Equal(p[2:18], clientNonce) {
		t.Fatal("handshake response metadata mismatch")
	}
	serverNonce := p[18:34]
	if !equalProof(p[34:], handshakeProof(cfg.Secret, "server", p[0], p[1], clientNonce, serverNonce)) {
		t.Fatal("server proof mismatch")
	}
	c2s, s2c := deriveKeys(cfg.Secret, clientNonce, serverNonce)
	sender := &cipherDirection{key: c2s, direction: 0}
	enc, err := encryptFrame(sender, packetBytes(LoginPacketID, testLoginPayload(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(clientSide, enc, cfg.MaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	return &testPeer{clientSide, reader, sender, &cipherDirection{key: s2c, direction: 1}, packet.NewServerPool(), make(map[uint32]int)}
}

func TestTCPListenerAcceptsAuthenticatedBackend(t *testing.T) {
	cfg, err := (Config{Address: "127.0.0.1:0", Secret: "unit-test-fake-secret"}).withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", cfg.Address)
	if err != nil {
		t.Fatal(err)
	}
	l := newListener(ln, cfg)
	defer l.Close()
	client, err := net.Dial("tcp", l.RemoteAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	loginTestPeer(t, client, cfg)
	select {
	case c := <-l.accepted:
		defer c.Close()
		if c.IdentityData().XUID != "253542493219" {
			t.Fatalf("accepted XUID=%q", c.IdentityData().XUID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TCP listener did not accept authenticated backend")
	}
}

func TestListenerCloseClosesActiveConnections(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer right.Close()
	listener := &Listener{net: ln, done: make(chan struct{}), conns: map[net.Conn]struct{}{left: {}}, players: map[net.Conn]struct{}{}}
	cfg, err := (Config{Secret: "unit-test-fake-secret"}).withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	_ = newConn(left, bufio.NewReader(left), loginMetadata{}, nil, nil, cfg, func() { listener.remove(left) })
	done := make(chan error, 1)
	go func() { done <- listener.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("listener close deadlocked on active connection")
	}
}

func TestWaterdogForwardPacket(t *testing.T) {
	// A real ForwardPacket payload has no RakNet batch header. The length
	// includes the two-byte Bedrock ID and the WorldReady epoch and ACK.
	wire := []byte{0xff, 4, 0xfc, 3, 1, 0}
	packets, err := decodeBatch(wire, maxBatchBytes, 0, packet.NewClientPool())
	if err != nil {
		t.Fatal(err)
	}
	ready, ok := packets[0].(*packet.Unknown)
	if !ok || ready.ID() != 0x1fc || !bytes.Equal(ready.Payload, []byte{1, 0}) {
		t.Fatalf("unexpected WorldReady packet: %#v", packets)
	}
	got, err := encodeBatch(packets, "none", 0)
	if err != nil || !bytes.Equal(got, wire) {
		t.Fatalf("encoded ForwardPacket = %x, err = %v", got, err)
	}
	if _, err := decodeBatch(append([]byte{0xfe}, wire...), maxBatchBytes, 0, packet.NewClientPool()); err == nil {
		t.Fatal("accepted a second batch header")
	}
}

func TestBatchCodecModes(t *testing.T) {
	if registered, ok := packet.CompressionByID(uint16(compressionZlib)); !ok || registered != packet.FlateCompression {
		t.Fatal("transport replaced gophertunnel's process-wide raw-DEFLATE codec")
	}
	input := &packet.RequestChunkRadius{ChunkRadius: 8}
	for _, mode := range []string{"zlib", "zstd", "none"} {
		t.Run(mode, func(t *testing.T) {
			batch, err := encodeBatch([]packet.Packet{input}, mode, 0)
			if err != nil {
				t.Fatal(err)
			}
			if want := map[string]byte{"zlib": 0, "zstd": 0xfe, "none": 0xff}[mode]; batch[0] != want {
				t.Fatalf("compression byte = %#x, want %#x", batch[0], want)
			}
			got, err := decodeBatch(batch, maxBatchBytes, 0, packet.NewClientPool())
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 {
				t.Fatalf("packet count=%d", len(got))
			}
			radius, ok := got[0].(*packet.RequestChunkRadius)
			if !ok || radius.ChunkRadius != 8 {
				t.Fatalf("decoded packet %#v", got[0])
			}
		})
	}
}

func TestZstdBatchDecompressionLimit(t *testing.T) {
	compressed, err := zstdCompression.Compress(bytes.Repeat([]byte("x"), 8192))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zstdCompression.Decompress(compressed, 1024); err == nil {
		t.Fatal("zstd decompression exceeded its output limit")
	}
}

func TestLoginMetadataAndPMUUID(t *testing.T) {
	meta, err := parseLogin(testLoginPayload(t), 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	if meta.Identity.Identity != UUIDFromXUID(meta.Identity.XUID).String() {
		t.Fatalf("identity=%s", meta.Identity.Identity)
	}
	if meta.Identity.DisplayName != "Tester" || meta.Client.GameVersion != protocol.CurrentVersion {
		t.Fatalf("metadata lost: %#v %#v", meta.Identity, meta.Client)
	}
	_, err = decompressClientData([]byte{1, 2, 3}, 1024)
	if err == nil {
		t.Fatal("invalid zlib client data accepted")
	}
}

func testLoginPayload(t *testing.T) []byte {
	t.Helper()
	clientJSON := []byte(`{"DeviceOS":7,"GameVersion":"` + protocol.CurrentVersion + `","LanguageCode":"en_US","SkinResourcePatch":"e30=","SkinID":"test","UIProfile":0}`)
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	_, _ = zw.Write(clientJSON)
	_ = zw.Close()
	var payload bytes.Buffer
	putString := func(s string) {
		_ = binary.Write(&payload, binary.BigEndian, uint16(len(s)))
		_, _ = payload.WriteString(s)
	}
	putString("127.0.0.1")
	_ = binary.Write(&payload, binary.BigEndian, uint16(19132))
	_ = binary.Write(&payload, binary.BigEndian, uint32(protocol.CurrentProtocol))
	payload.WriteByte(1)
	putString("253542493219")
	putString("Tester")
	_ = binary.Write(&payload, binary.BigEndian, uint32(compressed.Len()))
	_, _ = payload.Write(compressed.Bytes())
	return payload.Bytes()
}

func TestStartGameSessionState(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()
	go func() { _, _ = io.Copy(io.Discard, clientSide) }()
	cfg, err := (Config{Secret: "unit-test-fake-secret"}).withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{3}, 32)
	c := newConn(serverSide, bufio.NewReader(serverSide), loginMetadata{}, &cipherDirection{key: key, direction: 0}, &cipherDirection{key: key, direction: 1}, cfg, nil)
	go c.readLoop()
	defer c.Close()
	clientCipher := &cipherDirection{key: key, direction: 0}
	sendBatch := func(pks ...packet.Packet) {
		t.Helper()
		batch, err := encodeBatch(pks, "zlib", 0)
		if err != nil {
			t.Fatal(err)
		}
		body := packetBytes(ForwardPacketID, batch)
		frame, err := encryptFrame(clientCipher, body)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(clientSide, frame, DefaultMaxFrameBytes); err != nil {
			t.Fatal(err)
		}
	}
	result := make(chan error, 1)
	go func() {
		result <- c.StartGameContext(context.Background(), minecraft.GameData{EntityRuntimeID: 1, EntityUniqueID: 1, WorldName: "Test"})
	}()
	sendBatch(&packet.RequestChunkRadius{ChunkRadius: 8}, &packet.SetLocalPlayerAsInitialised{EntityRuntimeID: 1})
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("spawn state machine timed out")
	}
	if c.ChunkRadius() != 8 {
		t.Fatalf("chunk radius=%d", c.ChunkRadius())
	}
}
