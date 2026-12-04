package transport

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

var frameAAD = []byte("Transport/frame/v2")

type cipherDirection struct {
	key       []byte
	direction byte
	seq       uint64
}

func handshakeProof(secret, role string, version, capabilities byte, nonces ...[]byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	_, _ = m.Write([]byte("Transport/handshake/v2/" + role))
	_, _ = m.Write([]byte{version, capabilities})
	for _, nonce := range nonces {
		_, _ = m.Write(nonce)
	}
	return m.Sum(nil)
}

func deriveKeys(secret string, clientNonce, serverNonce []byte) (clientToServer, serverToClient []byte) {
	salt := append(append([]byte(nil), clientNonce...), serverNonce...)
	extract := hmac.New(sha256.New, salt)
	_, _ = extract.Write([]byte(secret))
	prk := extract.Sum(nil)
	expand := func(info string) []byte {
		m := hmac.New(sha256.New, prk)
		_, _ = m.Write([]byte(info))
		_, _ = m.Write([]byte{1})
		return m.Sum(nil)
	}
	base := expand("Transport/session/v2")
	// The directional HKDF calls use the session key as input keying material.
	deriveDirection := func(info string) []byte {
		m := hmac.New(sha256.New, make([]byte, 32))
		_, _ = m.Write(base)
		prk2 := m.Sum(nil)
		n := hmac.New(sha256.New, prk2)
		_, _ = n.Write([]byte(info))
		_, _ = n.Write([]byte{1})
		return n.Sum(nil)
	}
	return deriveDirection("Transport/c2s/v2"), deriveDirection("Transport/s2c/v2")
}

func encryptFrame(c *cipherDirection, plain []byte) ([]byte, error) {
	if c.seq == math.MaxUint64 {
		return nil, errors.New("transport sequence exhausted")
	}
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], c.seq)
	nonce := make([]byte, 12)
	if c.direction == 0 {
		copy(nonce, "TRC2")
	} else {
		copy(nonce, "TRS2")
	}
	copy(nonce[4:], seq[:])
	aead, err := chacha20poly1305.New(c.key)
	if err != nil {
		return nil, err
	}
	aad := append(append(append([]byte(nil), frameAAD...), c.direction), seq[:]...)
	out := make([]byte, 10, 10+len(plain)+aead.Overhead())
	out[0] = 0x7e
	out[1] = c.direction
	copy(out[2:], seq[:])
	out = aead.Seal(out, nonce, plain, aad)
	c.seq++
	return out, nil
}

func decryptFrame(c *cipherDirection, frame []byte) ([]byte, error) {
	if len(frame) < 26 || frame[0] != 0x7e || frame[1] != c.direction {
		return nil, errors.New("invalid encrypted Transport frame")
	}
	seq := frame[2:10]
	if binary.BigEndian.Uint64(seq) != c.seq {
		return nil, errors.New("unexpected Transport sequence")
	}
	nonce := make([]byte, 12)
	if c.direction == 0 {
		copy(nonce, "TRC2")
	} else {
		copy(nonce, "TRS2")
	}
	copy(nonce[4:], seq)
	aead, err := chacha20poly1305.New(c.key)
	if err != nil {
		return nil, err
	}
	aad := append(append(append([]byte(nil), frameAAD...), c.direction), seq...)
	plain, err := aead.Open(nil, nonce, frame[10:], aad)
	if err != nil {
		return nil, fmt.Errorf("Transport frame authentication failed: %w", err)
	}
	if c.seq == math.MaxUint64 {
		return nil, errors.New("transport sequence exhausted")
	}
	c.seq++
	return plain, nil
}

func equalProof(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}

func randomNonce() ([]byte, error) {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	return b, err
}
