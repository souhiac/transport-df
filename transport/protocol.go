package transport

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	ProtocolVersion           byte = 2
	CapabilityEncryption      byte = 1
	LoginPacketID             byte = 0x01
	DisconnectPacketID        byte = 0x02
	ForwardPacketID           byte = 0x03
	HandshakePacketID         byte = 0x04
	LatencyPacketID           byte = 0x05
	HandshakeResponsePacketID byte = 0x08
	DefaultMaxFrameBytes           = 2 << 20
)

var errFrameSize = errors.New("transport frame size is invalid")

func readFrame(r *bufio.Reader, max int) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := int64(binary.BigEndian.Uint32(header[:]))
	if n < 1 || n > int64(max) {
		return nil, errFrameSize
	}
	b := make([]byte, int(n))
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeFrame(w io.Writer, body []byte, max int) error {
	if len(body) == 0 || len(body) > max {
		return errFrameSize
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(body)))
	if err := writeFull(w, header[:]); err != nil {
		return err
	}
	return writeFull(w, body)
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func readPacketID(b []byte) (byte, []byte, error) {
	if len(b) == 0 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	var id uint64
	var n int
	for shift := uint(0); shift < 35; shift += 7 {
		if n >= len(b) {
			return 0, nil, io.ErrUnexpectedEOF
		}
		v := b[n]
		n++
		id |= uint64(v&0x7f) << shift
		if v&0x80 == 0 {
			if id > 0x7f {
				return 0, nil, fmt.Errorf("unsupported packet id %d", id)
			}
			return byte(id), b[n:], nil
		}
	}
	return 0, nil, errors.New("invalid packet id varint")
}

func packetBytes(id byte, payload []byte) []byte {
	return append([]byte{id}, payload...)
}
