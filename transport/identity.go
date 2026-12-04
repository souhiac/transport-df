package transport

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/login"
)

// UUIDFromXUID follows transport-pm's stable pocket-auth-1 UUID rule.
func UUIDFromXUID(xuid string) uuid.UUID {
	sum := md5.Sum([]byte("pocket-auth-1-xuid:" + xuid))
	sum[6] = (sum[6] & 0x0f) | 0x30
	sum[8] = (sum[8] & 0x3f) | 0x80
	return uuid.UUID(sum)
}

type loginMetadata struct {
	IP       string
	Port     uint16
	Protocol uint32
	Identity login.IdentityData
	Client   login.ClientData
}

func parseLogin(payload []byte, maxClientData int) (loginMetadata, error) {
	r := byteReader{b: payload}
	ip, err := r.sizedString16()
	if err != nil {
		return loginMetadata{}, fmt.Errorf("read forwarded IP: %w", err)
	}
	port, err := r.u16()
	if err != nil {
		return loginMetadata{}, err
	}
	proto, err := r.u32()
	if err != nil {
		return loginMetadata{}, err
	}
	v, err := r.u8()
	if err != nil {
		return loginMetadata{}, err
	}
	if v != 1 {
		return loginMetadata{}, fmt.Errorf("unsupported login metadata version %d", v)
	}
	xuid, err := r.sizedString16()
	if err != nil {
		return loginMetadata{}, err
	}
	name, err := r.sizedString16()
	if err != nil {
		return loginMetadata{}, err
	}
	n, err := r.u32()
	if err != nil {
		return loginMetadata{}, err
	}
	if n > uint32(maxClientData) || n > uint32(len(payload)-r.i) {
		return loginMetadata{}, errorsInvalidClientData
	}
	compressed := payload[r.i : r.i+int(n)]
	r.i += int(n)
	if r.i != len(payload) {
		return loginMetadata{}, fmt.Errorf("trailing bytes in login metadata")
	}
	if proto != uint32(protocol.CurrentProtocol) {
		return loginMetadata{}, fmt.Errorf("unsupported Bedrock protocol %d", proto)
	}
	if xuid == "" {
		return loginMetadata{}, fmt.Errorf("missing Xbox Live XUID")
	}
	identity := login.IdentityData{
		XUID:        xuid,
		Identity:    UUIDFromXUID(xuid).String(),
		DisplayName: name,
	}
	if err := identity.Validate(); err != nil {
		return loginMetadata{}, fmt.Errorf("invalid forwarded identity: %w", err)
	}
	if strings.TrimSpace(ip) == "" {
		return loginMetadata{}, fmt.Errorf("missing forwarded IP")
	}
	data, err := decompressClientData(compressed, maxClientData)
	if err != nil {
		return loginMetadata{}, err
	}
	var client login.ClientData
	if err := json.Unmarshal(data, &client); err != nil {
		return loginMetadata{}, fmt.Errorf("decode forwarded client data: %w", err)
	}
	if err := client.Validate(); err != nil {
		return loginMetadata{}, fmt.Errorf("invalid forwarded client data: %w", err)
	}
	return loginMetadata{
		IP:       ip,
		Port:     port,
		Protocol: proto,
		Identity: identity,
		Client:   client,
	}, nil
}

func (m loginMetadata) remoteAddr(fallback net.Addr) net.Addr {
	if ip := net.ParseIP(m.IP); ip != nil {
		return &net.TCPAddr{IP: ip, Port: int(m.Port)}
	}
	if host, port, err := net.SplitHostPort(m.IP); err == nil {
		if n, e := strconv.Atoi(port); e == nil {
			if ip := net.ParseIP(host); ip != nil {
				return &net.TCPAddr{IP: ip, Port: n}
			}
		}
	}
	return fallback
}

type byteReader struct {
	b []byte
	i int
}

func (r *byteReader) take(n int) ([]byte, error) {
	if n < 0 || n > len(r.b)-r.i {
		return nil, fmt.Errorf("truncated login metadata")
	}
	v := r.b[r.i : r.i+n]
	r.i += n
	return v, nil
}

func (r *byteReader) u8() (byte, error) {
	b, e := r.take(1)
	if e != nil {
		return 0, e
	}
	return b[0], nil
}

func (r *byteReader) u16() (uint16, error) {
	b, e := r.take(2)
	if e != nil {
		return 0, e
	}
	return binary.BigEndian.Uint16(b), nil
}

func (r *byteReader) u32() (uint32, error) {
	b, e := r.take(4)
	if e != nil {
		return 0, e
	}
	return binary.BigEndian.Uint32(b), nil
}

func (r *byteReader) sizedString16() (string, error) {
	n, e := r.u16()
	if e != nil {
		return "", e
	}
	b, e := r.take(int(n))
	return string(b), e
}
