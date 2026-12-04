package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/df-mc/dragonfly/server/session"
	"github.com/google/uuid"
	"github.com/sandertv/gophertunnel/minecraft"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/login"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
	"github.com/sandertv/gophertunnel/minecraft/resource"
)

type Conn struct {
	raw               net.Conn
	r                 *bufio.Reader
	meta              loginMetadata
	in                *cipherDirection
	out               *cipherDirection
	cfg               Config
	remove            func()
	writeMu           sync.Mutex
	closeOnce         sync.Once
	closed            chan struct{}
	inbox             chan []packet.Packet
	current           []packet.Packet
	early             []packet.Packet
	remote            net.Addr
	started           atomic.Bool
	chunkRadius       atomic.Int32
	cacheEnabled      atomic.Bool
	latency           atomic.Int64
	pendingPing       atomic.Int64
	shieldID          atomic.Int32
	gameData          minecraft.GameData
	resources         []*resource.Pack
	resourcesRequired bool
	downloadPacks     []*resource.Pack
	downloadIndex     int
	downloadChunk     uint32
}

func newConn(raw net.Conn, r *bufio.Reader, meta loginMetadata, in, out *cipherDirection, cfg Config, remove func()) *Conn {
	c := &Conn{
		raw:               raw,
		r:                 r,
		meta:              meta,
		in:                in,
		out:               out,
		cfg:               cfg,
		remove:            remove,
		closed:            make(chan struct{}),
		inbox:             make(chan []packet.Packet, 4),
		remote:            meta.remoteAddr(raw.RemoteAddr()),
		resources:         cfg.resources,
		resourcesRequired: cfg.resourcesRequired,
	}
	c.chunkRadius.Store(8)
	return c
}

func (c *Conn) start() {
	go c.readLoop()
}

func (c *Conn) readLoop() {
	window := time.Now()
	packetCount := 0
	for {
		frame, err := readFrame(c.r, c.cfg.MaxFrameBytes)
		if err != nil {
			c.Close()
			return
		}
		plain, err := decryptFrame(c.in, frame)
		if err != nil {
			c.Close()
			return
		}
		id, payload, err := readPacketID(plain)
		if err != nil {
			c.Close()
			return
		}
		switch id {
		case ForwardPacketID:
			packets, err := decodeBatch(payload, maxBatchBytes, c.shieldID.Load())
			if err != nil {
				c.cfg.Log.Debug("rejected malformed forwarded Bedrock batch", "remote", c.remote.String(), "error", err)
				c.Close()
				return
			}
			now := time.Now()
			if now.Sub(window) >= time.Second {
				window = now
				packetCount = 0
			}
			packetCount += len(packets)
			if packetCount > c.cfg.MaxPacketsPerSecond {
				c.cfg.Log.Debug("Transport packet rate limit exceeded", "remote", c.remote.String())
				c.Close()
				return
			}
			kept := packets[:0]
			for _, pk := range packets {
				switch p := pk.(type) {
				case *packet.ClientCacheStatus:
					c.cacheEnabled.Store(p.Enabled)
					continue
				case *packet.RequestChunkRadius:
					c.chunkRadius.Store(p.ChunkRadius)
				}
				kept = append(kept, pk)
			}
			if len(kept) > 0 {
				select {
				case c.inbox <- kept:
				case <-c.closed:
					return
				}
			}
		case DisconnectPacketID:
			_ = payload
			c.Close()
			return
		case LatencyPacketID:
			if err := c.handleLatency(payload); err != nil {
				c.Close()
				return
			}
		default:
			c.Close()
			return
		}
	}
}

func (c *Conn) handleLatency(p []byte) error {
	if len(p) != 16 {
		return errors.New("invalid Transport latency packet")
	}
	timestamp := int64(binary.LittleEndian.Uint64(p))
	upstream := int32(binary.LittleEndian.Uint32(p[8:12]))
	if upstream < 0 {
		return c.sendControl(LatencyPacketID, writeLatencyPayload(timestamp, 0, 0))
	}
	if c.pendingPing.CompareAndSwap(timestamp, 0) {
		elapsed := time.Since(time.UnixMilli(timestamp))
		if elapsed > 0 {
			c.latency.Store(int64(elapsed))
		}
	}
	return nil
}

func (c *Conn) pingLoop() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.closed:
			return
		case now := <-t.C:
			if pending := c.pendingPing.Load(); pending != 0 {
				if now.Sub(time.UnixMilli(pending)) > 10*time.Second {
					_ = c.Close()
					return
				}
				continue
			}
			stamp := now.UnixMilli()
			c.pendingPing.Store(stamp)
			if err := c.sendControl(LatencyPacketID, writeLatencyPayload(stamp, -1, -1)); err != nil {
				_ = c.Close()
				return
			}
		}
	}
}

func (c *Conn) sendControl(id byte, payload []byte) error {
	return c.sendBody(packetBytes(id, payload))
}

func (c *Conn) sendBody(plain []byte) error {
	if len(plain) > c.cfg.MaxFrameBytes-26 {
		return errFrameSize
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	select {
	case <-c.closed:
		return net.ErrClosed
	default:
	}
	frame, err := encryptFrame(c.out, plain)
	if err != nil {
		return err
	}
	if err = c.raw.SetWriteDeadline(time.Now().Add(c.cfg.WriteTimeout)); err != nil {
		return err
	}
	defer c.raw.SetWriteDeadline(time.Time{})
	if err := writeFrame(c.raw, frame, c.cfg.MaxFrameBytes); err != nil {
		_ = c.Close()
		return err
	}
	return nil
}

func (c *Conn) nextPacket(ctx context.Context) (packet.Packet, error) {
	if len(c.current) > 0 {
		pk := c.current[0]
		c.current = c.current[1:]
		return pk, nil
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closed:
		return nil, io.EOF
	case batch := <-c.inbox:
		if len(batch) == 0 {
			return nil, io.EOF
		}
		pk := batch[0]
		c.current = batch[1:]
		return pk, nil
	}
}

func (c *Conn) StartGameContext(ctx context.Context, data minecraft.GameData) error {
	if !c.started.CompareAndSwap(false, true) {
		return errors.New("Transport game already started")
	}
	c.gameData = data
	for _, item := range data.Items {
		if item.Name == "minecraft:shield" {
			c.shieldID.Store(int32(item.RuntimeID))
			break
		}
	}
	spawnCtx, cancel := context.WithTimeout(ctx, c.cfg.SpawnTimeout)
	defer cancel()
	if err := c.sendPacket(&packet.PlayStatus{Status: packet.PlayStatusLoginSuccess}); err != nil {
		return err
	}
	if err := c.sendResourcePackInfo(); err != nil {
		return err
	}
	if err := c.waitResourcePacks(spawnCtx); err != nil {
		return err
	}
	if err := c.sendStartGame(data); err != nil {
		return err
	}
	requested, initialised := false, false
	for !requested || !initialised {
		pk, err := c.nextPacket(spawnCtx)
		if err != nil {
			return fmt.Errorf("wait for Bedrock spawn sequence: %w", err)
		}
		switch p := pk.(type) {
		case *packet.RequestChunkRadius:
			if p.ChunkRadius < 1 {
				return fmt.Errorf("invalid requested chunk radius %d", p.ChunkRadius)
			}
			if err := c.sendPacket(&packet.ChunkRadiusUpdated{ChunkRadius: p.ChunkRadius}); err != nil {
				return err
			}
			if err := c.sendPacket(&packet.PlayStatus{Status: packet.PlayStatusPlayerSpawn}); err != nil {
				return err
			}
			if err := c.sendPacket(&packet.CreativeContent{}); err != nil {
				return err
			}
			requested = true
		case *packet.SetLocalPlayerAsInitialised:
			if p.EntityRuntimeID != data.EntityRuntimeID {
				return fmt.Errorf("player initialisation entity id %d does not match %d", p.EntityRuntimeID, data.EntityRuntimeID)
			}
			initialised = true
		default:
			if len(c.early) >= 2048 {
				return errors.New("too many packets arrived before spawn completed")
			}
			c.early = append(c.early, pk)
		}
	}
	go c.pingLoop()
	return nil
}

func (c *Conn) sendStartGame(data minecraft.GameData) error {
	if len(data.Dimensions) > 0 {
		if err := c.WritePacket(&packet.DimensionData{Definitions: data.Dimensions}); err != nil {
			return err
		}
	}
	structure := &packet.JigsawStructureData{
		StructureData: map[string]any{
			"processors":     []map[string]any{},
			"template_pools": []map[string]any{},
			"jigsaws":        []map[string]any{},
			"structure_sets": []map[string]any{},
		},
	}
	startGame := &packet.StartGame{
		Difficulty:                   data.Difficulty,
		EntityUniqueID:               data.EntityUniqueID,
		EntityRuntimeID:              data.EntityRuntimeID,
		PlayerGameMode:               data.PlayerGameMode,
		PlayerPosition:               data.PlayerPosition,
		Pitch:                        data.Pitch,
		Yaw:                          data.Yaw,
		WorldSeed:                    data.WorldSeed,
		Dimension:                    data.Dimension,
		WorldSpawn:                   data.WorldSpawn,
		EditorWorldType:              data.EditorWorldType,
		CreatedInEditor:              data.CreatedInEditor,
		ExportedFromEditor:           data.ExportedFromEditor,
		PersonaDisabled:              data.PersonaDisabled,
		CustomSkinsDisabled:          data.CustomSkinsDisabled,
		EmoteChatMuted:               data.EmoteChatMuted,
		GameRules:                    data.GameRules,
		Time:                         data.Time,
		DayCycleLockTime:             data.DayCycleLockTime,
		Blocks:                       data.CustomBlocks,
		AchievementsDisabled:         true,
		Generator:                    1,
		EducationFeaturesEnabled:     true,
		MultiPlayerGame:              true,
		MultiPlayerCorrelationID:     uuid.NewString(),
		CommandsEnabled:              true,
		WorldName:                    data.WorldName,
		LANBroadcastEnabled:          true,
		PlayerMovementSettings:       data.PlayerMovementSettings,
		WorldGameMode:                data.WorldGameMode,
		Hardcore:                     data.Hardcore,
		XBLBroadcastMode:             data.XBLBroadcastMode,
		ServerAuthoritativeInventory: data.ServerAuthoritativeInventory,
		PlayerPermissions:            data.PlayerPermissions,
		Experiments:                  data.Experiments,
		ClientSideGeneration:         data.ClientSideGeneration,
		ChatRestrictionLevel:         data.ChatRestrictionLevel,
		DisablePlayerInteractions:    data.DisablePlayerInteractions,
		BaseGameVersion:              data.BaseGameVersion,
		GameVersion:                  protocol.CurrentVersion,
		UseBlockNetworkIDHashes:      data.UseBlockNetworkIDHashes,
		PropertyData:                 data.PropertyData,
	}
	packets := []packet.Packet{
		structure,
		&packet.VoxelShapes{},
		startGame,
		&packet.ItemRegistry{Items: data.Items},
	}
	for _, pk := range packets {
		if err := c.WritePacket(pk); err != nil {
			return err
		}
	}
	return c.Flush()
}

func (c *Conn) sendResourcePackInfo() error {
	info := &packet.ResourcePacksInfo{TexturePackRequired: c.resourcesRequired}
	for _, pack := range c.resources {
		x := protocol.TexturePackInfo{
			UUID:        pack.UUID(),
			Version:     pack.Version(),
			Size:        uint64(pack.Len()),
			DownloadURL: pack.DownloadURL(),
			HasScripts:  pack.HasScripts(),
		}
		if pack.Encrypted() {
			x.ContentKey = pack.ContentKey()
			x.ContentIdentity = pack.Manifest().Header.UUID.String()
		}
		info.TexturePacks = append(info.TexturePacks, x)
	}
	return c.sendPacket(info)
}

func (c *Conn) waitResourcePacks(ctx context.Context) error {
	for {
		pk, err := c.nextPacket(ctx)
		if err != nil {
			return fmt.Errorf("wait for resource packs: %w", err)
		}
		switch p := pk.(type) {
		case *packet.ResourcePackClientResponse:
			switch p.Response {
			case packet.PackResponseRefused:
				return errors.New("client refused the server resource pack")
			case packet.PackResponseSendPacks:
				c.downloadPacks = nil
				c.downloadIndex = 0
				c.downloadChunk = 0
				for _, id := range p.PacksToDownload {
					pack, err := c.findResourcePack(id)
					if err != nil {
						return err
					}
					c.downloadPacks = append(c.downloadPacks, pack)
				}
				if len(c.downloadPacks) == 0 {
					return errors.New("client requested an empty resource pack list")
				}
				if err := c.sendResourcePackDataInfo(); err != nil {
					return err
				}
			case packet.PackResponseAllPacksDownloaded:
				stack := &packet.ResourcePackStack{
					TexturePackRequired: c.resourcesRequired,
					BaseGameVersion:     protocol.CurrentVersion,
					Experiments: []protocol.ExperimentData{
						{Name: "cameras", Enabled: true},
					},
				}
				for _, pack := range c.resources {
					stack.TexturePacks = append(stack.TexturePacks, protocol.StackResourcePack{
						UUID:    pack.UUID().String(),
						Version: pack.Version(),
					})
				}
				if err := c.sendPacket(stack); err != nil {
					return err
				}
			case packet.PackResponseCompleted:
				return nil
			default:
				return fmt.Errorf("unknown resource pack response %d", p.Response)
			}
		case *packet.ResourcePackChunkRequest:
			if err := c.sendResourcePackChunk(p); err != nil {
				return err
			}
		default:
			if len(c.early) >= 2048 {
				return errors.New("too many packets arrived before spawn completed")
			}
			c.early = append(c.early, pk)
		}
	}
}

func (c *Conn) findResourcePack(id string) (*resource.Pack, error) {
	uuidVersion, _, _ := strings.Cut(id, "_")
	for _, pack := range c.resources {
		if pack.UUID().String() == uuidVersion {
			return pack, nil
		}
	}
	return nil, fmt.Errorf("client requested unknown resource pack %q", id)
}

func (c *Conn) sendResourcePackDataInfo() error {
	pack := c.downloadPacks[c.downloadIndex]
	chunkSize := uint32(1 << 20)
	hash := pack.Checksum()
	return c.sendPacket(&packet.ResourcePackDataInfo{
		UUID:          pack.UUID().String() + "_" + pack.Version(),
		DataChunkSize: chunkSize,
		ChunkCount:    uint32(pack.DataChunkCount(int(chunkSize))),
		Size:          uint64(pack.Len()),
		Hash:          hash[:],
		PackType:      packet.ResourcePackTypeResources,
	})
}

func (c *Conn) sendResourcePackChunk(req *packet.ResourcePackChunkRequest) error {
	if c.downloadIndex >= len(c.downloadPacks) {
		return errors.New("unexpected resource pack chunk request")
	}
	pack := c.downloadPacks[c.downloadIndex]
	chunkSize := uint64(1 << 20)
	if !strings.HasPrefix(req.UUID, pack.UUID().String()+"_") {
		return errors.New("resource pack chunk UUID does not match")
	}
	if req.ChunkIndex < 0 || uint32(req.ChunkIndex) != c.downloadChunk {
		return fmt.Errorf("resource pack chunk out of order: got %d, want %d", req.ChunkIndex, c.downloadChunk)
	}
	offset := uint64(req.ChunkIndex) * chunkSize
	if offset >= uint64(pack.Len()) {
		return errors.New("resource pack chunk offset is out of range")
	}
	size := min(chunkSize, uint64(pack.Len())-offset)
	data := make([]byte, int(size))
	n, err := pack.ReadAt(data, int64(offset))
	if err != nil && err != io.EOF {
		return err
	}
	data = data[:n]
	err = c.sendPacket(&packet.ResourcePackChunkData{
		UUID:       req.UUID,
		ChunkIndex: uint32(req.ChunkIndex),
		DataOffset: offset,
		Data:       data,
	})
	if err != nil {
		return err
	}
	c.downloadChunk++
	if offset+uint64(n) >= uint64(pack.Len()) {
		c.downloadIndex++
		c.downloadChunk = 0
		if c.downloadIndex < len(c.downloadPacks) {
			return c.sendResourcePackDataInfo()
		}
	}
	return nil
}

func (c *Conn) IdentityData() login.IdentityData {
	return c.meta.Identity
}

func (c *Conn) ClientData() login.ClientData {
	return c.meta.Client
}

func (c *Conn) ClientCacheEnabled() bool {
	return c.cacheEnabled.Load()
}

func (c *Conn) ChunkRadius() int {
	return int(c.chunkRadius.Load())
}

func (c *Conn) Latency() time.Duration {
	return time.Duration(c.latency.Load())
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *Conn) Flush() error {
	return nil
}

func (c *Conn) ReadPacket() (packet.Packet, error) {
	for {
		if len(c.early) > 0 {
			pk := c.early[0]
			c.early = c.early[1:]
			return pk, nil
		}
		pk, err := c.nextPacket(context.Background())
		if err != nil {
			return nil, err
		}
		if p, ok := pk.(*packet.RequestChunkRadius); ok {
			if p.ChunkRadius < 1 {
				return nil, fmt.Errorf("invalid requested chunk radius %d", p.ChunkRadius)
			}
			c.chunkRadius.Store(p.ChunkRadius)
		}
		if _, ok := pk.(*packet.SetLocalPlayerAsInitialised); ok {
			continue
		}
		return pk, nil
	}
}

func (c *Conn) WritePacket(pk packet.Packet) error {
	batch, err := encodeBatch([]packet.Packet{pk}, c.cfg.Compression, c.shieldID.Load())
	if err != nil {
		return err
	}
	return c.sendBody(packetBytes(ForwardPacketID, batch))
}

func (c *Conn) sendPacket(pk packet.Packet) error {
	return c.WritePacket(pk)
}

func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closed)
		err = c.raw.Close()
		if c.remove != nil {
			c.remove()
		}
	})
	return err
}

var _ session.Conn = (*Conn)(nil)
