package transport

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/df-mc/dragonfly/server/session"
)

type Listener struct {
	net        net.Listener
	cfg        Config
	done       chan struct{}
	accepted   chan *Conn
	handshakes chan struct{}
	mu         sync.Mutex
	conns      map[net.Conn]struct{}
	players    map[net.Conn]struct{}
	closeOnce  sync.Once
}

func newListener(l net.Listener, c Config) *Listener {
	x := &Listener{
		net:        l,
		cfg:        c,
		done:       make(chan struct{}),
		accepted:   make(chan *Conn, 128),
		handshakes: make(chan struct{}, 128),
		conns:      map[net.Conn]struct{}{},
		players:    map[net.Conn]struct{}{},
	}
	go x.acceptLoop()
	return x
}

func (l *Listener) acceptLoop() {
	for {
		raw, err := l.net.Accept()
		if err != nil {
			select {
			case <-l.done:
				return
			default:
				l.cfg.Log.Error("Transport accept failed", "error", err)
				continue
			}
		}
		l.mu.Lock()
		select {
		case <-l.done:
			l.mu.Unlock()
			_ = raw.Close()
			return
		default:
			l.conns[raw] = struct{}{}
		}
		l.mu.Unlock()
		select {
		case l.handshakes <- struct{}{}:
			go func() {
				defer func() { <-l.handshakes }()
				l.handshake(raw)
			}()
		default:
			l.remove(raw)
			_ = raw.Close()
		}
	}
}

func (l *Listener) handshake(raw net.Conn) {
	active, err := l.authenticate(raw)
	if err != nil {
		l.cfg.Log.Debug("rejected Transport connection", "remote", raw.RemoteAddr().String(), "error", err)
		l.remove(raw)
		_ = raw.Close()
		return
	}
	if l.cfg.allower != nil {
		if reason, ok := l.cfg.allower.Allow(active.RemoteAddr(), active.IdentityData(), active.ClientData()); !ok {
			_ = active.sendControl(DisconnectPacketID, []byte(reason))
			_ = active.Close()
			return
		}
	}
	l.mu.Lock()
	if l.cfg.maxPlayers > 0 && len(l.players) >= l.cfg.maxPlayers {
		l.mu.Unlock()
		_ = active.sendControl(DisconnectPacketID, []byte("Server is full"))
		_ = active.Close()
		return
	}
	l.players[raw] = struct{}{}
	l.mu.Unlock()
	select {
	case l.accepted <- active:
		active.start()
	case <-l.done:
		_ = active.Close()
	}
}

func (l *Listener) authenticate(raw net.Conn) (*Conn, error) {
	if err := raw.SetDeadline(time.Now().Add(l.cfg.HandshakeTimeout)); err != nil {
		return nil, err
	}
	r := bufio.NewReader(raw)
	// A v2 handshake is exactly 51 bytes including its packet ID. Bound it
	// independently from the much larger authenticated login frame.
	frame, err := readFrame(r, min(l.cfg.MaxFrameBytes, 64))
	if err != nil {
		return nil, fmt.Errorf("read handshake: %w", err)
	}
	id, p, err := readPacketID(frame)
	if err != nil {
		return nil, err
	}
	if id != HandshakePacketID || len(p) != 50 {
		return nil, errors.New("expected a 50-byte Transport v2 handshake")
	}
	version, caps := p[0], p[1]
	clientNonce, clientProof := p[2:18], p[18:50]
	if version != ProtocolVersion {
		return nil, fmt.Errorf("unsupported Transport protocol version %d", version)
	}
	if caps&CapabilityEncryption == 0 {
		return nil, errors.New("client did not negotiate Transport encryption")
	}
	if !equalProof(handshakeProof(l.cfg.Secret, "client", version, caps, clientNonce), clientProof) {
		return nil, errors.New("Transport client authentication failed")
	}
	serverNonce := make([]byte, 16)
	if _, err := rand.Read(serverNonce); err != nil {
		return nil, err
	}
	proof := handshakeProof(l.cfg.Secret, "server", ProtocolVersion, CapabilityEncryption, clientNonce, serverNonce)
	response := []byte{HandshakeResponsePacketID, ProtocolVersion, CapabilityEncryption}
	response = append(response, clientNonce...)
	response = append(response, serverNonce...)
	response = append(response, proof...)
	if err := writeFrame(raw, response, l.cfg.MaxFrameBytes); err != nil {
		return nil, fmt.Errorf("write handshake response: %w", err)
	}
	clientToServer, serverToClient := deriveKeys(l.cfg.Secret, clientNonce, serverNonce)
	in := &cipherDirection{key: clientToServer, direction: 0}
	out := &cipherDirection{key: serverToClient, direction: 1}
	loginFrame, err := readFrame(r, l.cfg.MaxFrameBytes)
	if err != nil {
		return nil, fmt.Errorf("read encrypted login: %w", err)
	}
	plain, err := decryptFrame(in, loginFrame)
	if err != nil {
		return nil, err
	}
	id, p, err = readPacketID(plain)
	if err != nil {
		return nil, err
	}
	if id != LoginPacketID {
		return nil, fmt.Errorf("expected Transport LoginPacket, got 0x%02x", id)
	}
	metadata, err := parseLogin(p, l.cfg.MaxClientDataBytes)
	if err != nil {
		return nil, err
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return newConn(raw, r, metadata, in, out, l.cfg, func() { l.remove(raw) }), nil
}

func (l *Listener) Accept() (session.Conn, error) {
	select {
	case c := <-l.accepted:
		if c == nil {
			return nil, net.ErrClosed
		}
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *Listener) Disconnect(conn session.Conn, reason string) error {
	c, ok := conn.(*Conn)
	if !ok {
		return fmt.Errorf("connection does not belong to this Transport listener")
	}
	_ = c.sendControl(DisconnectPacketID, []byte(reason))
	return c.Close()
}

func (l *Listener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.done)
		err = l.net.Close()
		l.mu.Lock()
		connections := make([]net.Conn, 0, len(l.conns))
		for c := range l.conns {
			connections = append(connections, c)
		}
		l.mu.Unlock()
		for _, c := range connections {
			_ = c.Close()
		}
	})
	return err
}

func (l *Listener) remove(c net.Conn) {
	l.mu.Lock()
	delete(l.conns, c)
	delete(l.players, c)
	l.mu.Unlock()
}

func (l *Listener) RemoteAddr() net.Addr {
	return l.net.Addr()
}

func writeLatencyPayload(timestamp int64, upstream, downstream int32) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint64(b, uint64(timestamp))
	binary.LittleEndian.PutUint32(b[8:], uint32(upstream))
	binary.LittleEndian.PutUint32(b[12:], uint32(downstream))
	return b
}

var _ interface {
	Accept() (session.Conn, error)
	Disconnect(session.Conn, string) error
	io.Closer
} = (*Listener)(nil)
