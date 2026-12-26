package transport

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/df-mc/dragonfly/server"
	"github.com/df-mc/dragonfly/server/block/cube"
	"github.com/df-mc/dragonfly/server/entity"
	"github.com/df-mc/dragonfly/server/player"
	"github.com/df-mc/dragonfly/server/world"
	"github.com/go-gl/mathgl/mgl32"
	"github.com/go-gl/mathgl/mgl64"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
	souhidf "github.com/souhiac/souhi-df"
)

// The proxy side uses the Transport fixture, while Dragonfly owns the real
// session, world and inventory. No public game port or external account.
func TestSouhiDragonflySession(t *testing.T) {
	cfg, err := (Config{Address: "127.0.0.1:0", Secret: "unit-test-fake-secret"}).withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	var bridge souhidf.Bridge
	var addr net.Addr
	open := bridge.Wrap(func(conf server.Config) (server.Listener, error) {
		l, err := ListenerFunc(cfg)(conf)
		if err == nil {
			addr = l.(*Listener).RemoteAddr()
		}
		return l, err
	})
	srv := server.Config{
		Listeners:      []func(server.Config) (server.Listener, error){open},
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		MaxChunkRadius: 4, DisableResourceBuilding: true,
	}.New()
	if addr == nil {
		t.Fatal("no Transport listener")
	}
	other := world.New()
	defer other.Close()
	srv.Listen()
	defer srv.Close()
	joined := make(chan *world.EntityHandle, 1)
	go func() {
		for p := range srv.Accept() {
			if !bridge.Attach(p) || bridge.Attach(p) {
				t.Error("a connection must bind exactly once")
			}
			joined <- p.H()
		}
	}()
	client, err := net.DialTimeout("tcp", addr.String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	peer := loginTestPeer(t, client, cfg)
	// Waterdog's login filter consumes pack replies. The backend must reach
	// StartGame without waiting for any simulated resource pack responses.
	peer.receive(t, packet.IDResourcePacksInfo)
	peer.receive(t, packet.IDResourcePackStack)
	start := peer.receive(t, packet.IDStartGame).(*packet.StartGame)
	peer.receive(t, packet.IDItemRegistry)
	peer.send(t, &packet.RequestChunkRadius{ChunkRadius: 4})
	status := peer.receive(t, packet.IDPlayStatus).(*packet.PlayStatus)
	if status.Status != packet.PlayStatusPlayerSpawn {
		t.Fatalf("spawn status %d", status.Status)
	}
	peer.send(t, &packet.SetLocalPlayerAsInitialised{EntityRuntimeID: start.EntityRuntimeID})
	var handle *world.EntityHandle
	select {
	case handle = <-joined:
	case <-time.After(5 * time.Second):
		t.Fatal("Dragonfly did not spawn the player")
	}
	grants := peer.receive(t, 0x1f8).(*packet.Unknown).Payload
	if !bytes.Contains(grants, []byte(handle.UUID().String())) || !bytes.HasSuffix(grants, []byte{1, 0}) {
		t.Fatalf("unexpected default permission update %x", grants)
	}
	position := peer.receive(t, 0x1fd).(*packet.Unknown).Payload
	if len(position) != 13 || position[0] != 0 {
		t.Fatalf("unexpected initial position %x", position)
	}

	assertSlot := func(want int) {
		t.Helper()
		slot, err := player.Call(t.Context(), handle, func(_ *world.Tx, p *player.Player) (int, error) {
			return p.Data().HeldSlot, nil
		})
		if err != nil || slot != want {
			t.Fatalf("held slot = %d, want %d, err = %v", slot, want, err)
		}
	}
	peer.action(t, []byte{1, 0, 0, 3}, 0)
	assertSlot(3)
	peer.action(t, []byte{1, 0, 0, 4}, 1) // Duplicate ID.
	peer.action(t, []byte{2, 1, 0, 5}, 2) // Different world.
	peer.action(t, []byte{3, 0, 0, 9}, 1) // Outside hotbar.
	assertSlot(3)

	// Native traffic is still dispatched by Dragonfly. The following
	// private request acts as a barrier after that native transaction.
	peer.send(t, &packet.MobEquipment{EntityRuntimeID: start.EntityRuntimeID, InventorySlot: 2, HotBarSlot: 2},
		&packet.Unknown{PacketID: 0x1fe, Payload: []byte{7, 0, 0, 0}})
	peer.receive(t, 0x1fd)
	assertSlot(2)
	peer.action(t, append([]byte{4, 0, 3, 2, 1}, make([]byte, 24)...), 1) // No offhand substitution.
	assertSlot(2)
	if peer.seen[packet.IDLevelChunk] == 0 {
		peer.receive(t, packet.IDLevelChunk)
	}
	testInteractions(t, peer, handle)
	testWorldTransition(t, peer, handle, other, 1, 10)
	testWorldTransition(t, peer, handle, srv.Nether(), 2, 13)
}

func testInteractions(t *testing.T, peer *testPeer, handle *world.EntityHandle) {
	t.Helper()
	pos, err := player.Call(t.Context(), handle, func(tx *world.Tx, p *player.Player) (cube.Pos, error) {
		tx.AddEntity(entity.NewText("target", p.Position().Add(mgl64.Vec3{1, 0, 0})))
		return cube.PosFromVec3(p.Position()), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	target := peer.receive(t, packet.IDAddActor).(*packet.AddActor).EntityRuntimeID
	for _, kind := range []byte{1, 2} {
		var b bytes.Buffer
		b.Write([]byte{4 + kind, 0, kind})
		protocol.NewWriter(&b, 0).Varuint64(&target)
		b.Write([]byte{2, 0})
		if kind == 2 {
			b.Write(make([]byte, 12))
		}
		peer.action(t, b.Bytes(), 3)
	}
	peer.action(t, append([]byte{7, 0, 3, 2, 0}, make([]byte, 24)...), 3)
	peer.action(t, append([]byte{8, 0, 5, 2, 0, 0}, make([]byte, 12)...), 3)
	// Send and resynchronise a nearby position in the player's watched column.
	var b bytes.Buffer
	w := protocol.NewWriter(&b, 0)
	x, y, z := int32(pos.X()), int32(pos.Y()), int32(pos.Z())
	writePos := func() {
		w.Varint32(&x)
		w.Varint32(&y)
		w.Varint32(&z)
	}
	b.Write([]byte{9, 0, 4, 2, 0})
	writePos()
	b.WriteByte(2) // Zig-zag face up.
	b.Write(make([]byte, 25))
	peer.action(t, b.Bytes(), 3)
	b.Reset()
	b.Write([]byte{24, 0, 1})
	writePos()
	b.WriteByte(1)
	cx, cz := x>>4, z>>4
	w.Varint32(&cx)
	w.Varint32(&cz)
	peer.send(t, &packet.Unknown{PacketID: 0x1fe, Payload: b.Bytes()})
	peer.receive(t, packet.IDUpdateBlock)
	peer.receive(t, packet.IDSubChunk)
	b.Reset()
	dest := mgl32.Vec3{float32(x) + 0.75, float32(y) + 1, float32(z) + 0.5}
	w.Vec3(&dest)
	yaw, pitch := float32(34.5), float32(-11.25)
	w.Float32(&yaw)
	w.Float32(&pitch)
	b.WriteByte(0)
	peer.send(t, &packet.Unknown{PacketID: 0x1f9, Payload: b.Bytes()})
	move := peer.receive(t, packet.IDMovePlayer).(*packet.MovePlayer)
	if move.Mode != packet.MoveModeTeleport || move.Yaw != yaw || move.HeadYaw != yaw || move.Pitch != pitch {
		t.Fatalf("unexpected teleport mode or rotation: %#v", move)
	}
	got := peer.receive(t, 0x1fd).(*packet.Unknown).Payload
	if len(got) != 13 || !bytes.Equal(got[1:], b.Bytes()[:12]) {
		t.Fatalf("position after teleport %x, want %x", got, b.Bytes()[:12])
	}
}

func testWorldTransition(t *testing.T, peer *testPeer, handle *world.EntityHandle, dest *world.World, epoch, actionID byte) {
	t.Helper()
	dim, ok := world.DimensionID(dest.Dimension())
	if !ok {
		t.Fatal("unknown dimension")
	}
	moves := peer.seen[packet.IDMovePlayer]
	task, err := player.Call(t.Context(), handle, func(tx *world.Tx, p *player.Player) (*world.Task, error) {
		h := tx.RemoveEntity(p)
		return dest.Do(func(tx *world.Tx) {
			tx.AddEntityAt(h, mgl64.Vec3{0.5, 65, 0.5})
		}), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	changed := peer.receive(t, 0x1fb).(*packet.Unknown).Payload
	if peer.seen[packet.IDChangeDimension] != 0 {
		t.Fatal("native dimension change arrived before Souhi announced the world")
	}
	if dim == 0 {
		if peer.seen[packet.IDMovePlayer] != moves {
			t.Fatal("same-dimension teleport arrived before Souhi announced the world")
		}
		if move := peer.receive(t, packet.IDMovePlayer).(*packet.MovePlayer); move.Mode != packet.MoveModeTeleport {
			t.Fatalf("same-dimension movement mode %d", move.Mode)
		}
	} else {
		peer.receive(t, packet.IDChangeDimension)
	}
	if col := peer.receive(t, packet.IDLevelChunk).(*packet.LevelChunk); col.Dimension != int32(dim) {
		t.Fatalf("wrong dimension for destination column: %v", col.Dimension)
	}
	if len(changed) < 23 || changed[0] != epoch {
		t.Fatalf("world change %x", changed)
	}
	peer.action(t, []byte{actionID, epoch, 0, 4}, 2)
	beforeInventory, beforeState := peer.seen[packet.IDInventoryContent], peer.seen[packet.IDSetActorData]
	peer.send(t, &packet.Unknown{PacketID: 0x1fc, Payload: []byte{epoch, 0}})
	if ack := peer.receive(t, 0x1fc).(*packet.Unknown).Payload; !bytes.Equal(ack, []byte{epoch, 1}) {
		t.Fatalf("world ready %x", ack)
	}
	if peer.seen[packet.IDInventoryContent] < beforeInventory+4 || peer.seen[packet.IDSetActorData] <= beforeState {
		t.Fatal("Souhi acknowledged the transition before the native state refresh")
	}
	if snapshot := peer.receive(t, 0x1fd).(*packet.Unknown).Payload; len(snapshot) != 13 || snapshot[0] != epoch {
		t.Fatalf("position with stale epoch %x", snapshot)
	}
	peer.action(t, []byte{actionID + 1, epoch - 1, 0, 5}, 2)
	peer.action(t, []byte{actionID + 2, epoch, 0, 6}, 0)
}

func (p *testPeer) send(t *testing.T, packets ...packet.Packet) {
	t.Helper()
	batch, err := encodeBatch(packets, "zlib", 0)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := encryptFrame(p.sender, packetBytes(ForwardPacketID, batch))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(p, frame, DefaultMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
}

func (p *testPeer) receive(t *testing.T, want uint32) packet.Packet {
	t.Helper()
	for {
		frame, err := readFrame(p.reader, DefaultMaxFrameBytes)
		if err != nil {
			t.Fatalf("waiting for packet %#x: %v", want, err)
		}
		plain, err := decryptFrame(p.receiver, frame)
		if err != nil {
			t.Fatal(err)
		}
		id, payload, err := readPacketID(plain)
		if err != nil {
			t.Fatal(err)
		}
		if id == LatencyPacketID {
			continue
		}
		if id != ForwardPacketID {
			t.Fatalf("unexpected Transport packet #%d: %s", id, payload)
		}
		batch, err := splitBatch(payload, maxBatchBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range batch {
			// Dragonfly's server-originated item registry exceeds the
			// gophertunnel limit for arrays received from clients.
			pkt, err := decodePacket(raw, p.pool, 0, false)
			if err != nil {
				t.Fatal(err)
			}
			if sc, ok := pkt.(*packet.SubChunk); ok && len(sc.SubChunkEntries) == 0 {
				t.Fatal("internal session boundary was forwarded to Transport")
			}
			p.seen[pkt.ID()]++
			if pkt.ID() == want {
				return pkt
			}
		}
	}
}

func (p *testPeer) action(t *testing.T, payload []byte, status byte) {
	t.Helper()
	p.send(t, &packet.Unknown{PacketID: 0x1fa, Payload: payload})
	got := p.receive(t, 0x1ff).(*packet.Unknown).Payload
	if want := []byte{1, payload[0], payload[1], status}; !bytes.Equal(got, want) {
		t.Fatalf("action result %x, want %x", got, want)
	}
}
