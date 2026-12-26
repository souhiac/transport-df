package transport

import (
	"bytes"
	"fmt"
	"io"
	"sync"

	"github.com/klauspost/compress/zstd"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

const (
	compressionNone    byte = 0xff
	compressionZlib    byte = 0x00
	compressionZstd    byte = 0xfe
	maxPacketsPerBatch      = 100
	maxBatchBytes           = 2 << 20
)

type zstdBatchCompression struct{}

var zstdEncoders = sync.Pool{
	New: func() any {
		e, err := zstd.NewWriter(nil)
		if err != nil {
			panic(err)
		}
		return e
	},
}

var zstdDecoders = sync.Pool{
	New: func() any {
		d, err := zstd.NewReader(
			nil,
			zstd.WithDecoderMaxMemory(uint64(maxBatchBytes)*2),
			zstd.WithDecoderConcurrency(1),
		)
		if err != nil {
			panic(err)
		}
		return d
	},
}

func (*zstdBatchCompression) EncodeCompression() uint16 {
	return uint16(compressionZstd)
}

func (*zstdBatchCompression) Compress(b []byte) ([]byte, error) {
	e := zstdEncoders.Get().(*zstd.Encoder)
	out := e.EncodeAll(b, nil)
	zstdEncoders.Put(e)
	return out, nil
}
func (*zstdBatchCompression) Decompress(b []byte, limit int) ([]byte, error) {
	d := zstdDecoders.Get().(*zstd.Decoder)
	e := d.Reset(bytes.NewReader(b))
	if e != nil {
		zstdDecoders.Put(d)
		return nil, e
	}
	out, e := io.ReadAll(io.LimitReader(d, int64(limit)+1))
	zstdDecoders.Put(d)
	if e != nil {
		return nil, e
	}
	if len(out) > limit {
		return nil, fmt.Errorf("batch exceeds decompressed limit %d", limit)
	}
	return out, nil
}

var (
	zlibCompression packet.Compression = packet.FlateCompression
	zstdCompression packet.Compression = &zstdBatchCompression{}
)

func init() {
	packet.RegisterCompression(zstdCompression)
}

// Waterdog's ForwardPacket already frames the batch. Its first byte is the
// compression algorithm, even for zstd (0xfe), never a separate RakNet header.
type forwardBatch struct {
	*bytes.Buffer
}

func (*forwardBatch) BatchHeader() []byte { return nil }

func (b *forwardBatch) ReadPacket() ([]byte, error) {
	return b.Next(b.Len()), nil
}

func decodeBatch(data []byte, maxBytes int, shieldID int32, pool packet.Pool) ([]packet.Packet, error) {
	frames, err := splitBatch(data, maxBytes)
	if err != nil {
		return nil, err
	}
	out := make([]packet.Packet, 0, len(frames))
	for _, frame := range frames {
		pk, err := decodePacket(frame, pool, shieldID, true)
		if err != nil {
			return nil, err
		}
		out = append(out, pk)
	}
	return out, nil
}

func splitBatch(data []byte, maxBytes int) ([][]byte, error) {
	if len(data) < 3 || len(data) > DefaultMaxFrameBytes {
		return nil, fmt.Errorf("invalid Bedrock batch size")
	}
	var compression packet.Compression
	switch data[0] {
	case compressionNone:
		compression = packet.NopCompression
	case compressionZlib:
		compression = zlibCompression
	case compressionZstd:
		compression = zstdCompression
	default:
		return nil, fmt.Errorf("unsupported Bedrock compression id %02x", data[0])
	}
	d := packet.NewDecoder(&forwardBatch{bytes.NewBuffer(data)})
	d.EnableCompression(compression, maxBytes)
	frames, err := d.Decode()
	if err != nil {
		return nil, fmt.Errorf("decode Bedrock batch: %w", err)
	}
	if len(frames) == 0 || len(frames) > maxPacketsPerBatch {
		return nil, fmt.Errorf("Bedrock batch packet count %d exceeds limit %d", len(frames), maxPacketsPerBatch)
	}
	return frames, nil
}

func decodePacket(frame []byte, pool packet.Pool, shieldID int32, limits bool) (pk packet.Packet, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("decode Bedrock packet: %v", v)
		}
	}()
	r := bytes.NewReader(frame)
	var id uint32
	if err = protocol.Varuint32(r, &id); err != nil {
		return nil, err
	}
	factory, ok := pool[id]
	if !ok {
		pk = &packet.Unknown{PacketID: id}
	} else {
		pk = factory()
	}
	reader := protocol.NewReader(r, shieldID, limits)
	pk.Marshal(reader)
	if r.Len() != 0 {
		return nil, fmt.Errorf("Bedrock packet %d has %d trailing bytes", id, r.Len())
	}
	return pk, nil
}

func encodeBatch(packets []packet.Packet, mode string, shieldID int32) ([]byte, error) {
	if len(packets) == 0 || len(packets) > maxPacketsPerBatch {
		return nil, fmt.Errorf("invalid Bedrock batch packet count %d", len(packets))
	}
	wire := make([][]byte, 0, len(packets))
	for _, pk := range packets {
		var b bytes.Buffer
		h := packet.Header{PacketID: pk.ID()}
		if err := h.Write(&b); err != nil {
			return nil, err
		}
		pk.Marshal(protocol.NewWriter(&b, shieldID))
		if b.Len() == 0 {
			return nil, fmt.Errorf("empty Bedrock packet %T", pk)
		}
		wire = append(wire, b.Bytes())
	}
	var compression packet.Compression
	switch mode {
	case "zlib":
		compression = zlibCompression
	case "zstd":
		compression = zstdCompression
	case "none":
		compression = packet.NopCompression
	default:
		return nil, fmt.Errorf("unknown compression mode %q", mode)
	}
	batch := &forwardBatch{new(bytes.Buffer)}
	e := packet.NewEncoder(batch)
	e.EnableCompression(compression, 0)
	if err := e.Encode(wire); err != nil {
		return nil, err
	}
	if batch.Len() > DefaultMaxFrameBytes {
		return nil, fmt.Errorf("encoded Bedrock batch exceeds frame limit")
	}
	return batch.Bytes(), nil
}
