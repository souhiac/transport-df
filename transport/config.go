package transport

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/df-mc/dragonfly/server"
	"github.com/sandertv/gophertunnel/minecraft/resource"
)

// Config contains options for the Dragonfly Transport v2 listener.
type Config struct {
	Address             string
	Secret              string
	HandshakeTimeout    time.Duration
	SpawnTimeout        time.Duration
	WriteTimeout        time.Duration
	MaxFrameBytes       int
	MaxClientDataBytes  int
	MaxPacketsPerSecond int
	Compression         string
	Log                 *slog.Logger
	resources           []*resource.Pack
	resourcesRequired   bool
	allower             server.Allower
	maxPlayers          int
}

func (c Config) withDefaults() (Config, error) {
	if c.Address == "" {
		c.Address = "127.0.0.1:19133"
	}
	if c.Secret == "" {
		return c, errors.New("Transport shared secret must be set")
	}
	if c.HandshakeTimeout == 0 {
		c.HandshakeTimeout = 5 * time.Second
	}
	if c.SpawnTimeout == 0 {
		c.SpawnTimeout = time.Minute
	}
	if c.WriteTimeout == 0 {
		c.WriteTimeout = 10 * time.Second
	}
	if c.MaxFrameBytes == 0 {
		c.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if c.MaxClientDataBytes == 0 {
		c.MaxClientDataBytes = 2 << 20
	}
	if c.MaxPacketsPerSecond == 0 {
		c.MaxPacketsPerSecond = 750
	}
	if c.Compression == "" {
		c.Compression = "zlib"
	}
	if c.HandshakeTimeout < time.Second || c.HandshakeTimeout > 30*time.Second {
		return c, fmt.Errorf("handshake timeout must be between 1 and 30 seconds")
	}
	if c.SpawnTimeout < time.Second || c.SpawnTimeout > 5*time.Minute {
		return c, fmt.Errorf("spawn timeout must be between 1 second and 5 minutes")
	}
	if c.MaxFrameBytes < 1024 || c.MaxFrameBytes > 16<<20 {
		return c, fmt.Errorf("max frame bytes must be between 1 KiB and 16 MiB")
	}
	if c.MaxClientDataBytes < 1024 || c.MaxClientDataBytes > 2<<20 {
		return c, fmt.Errorf("max client data bytes must be between 1 KiB and 2 MiB")
	}
	if c.MaxPacketsPerSecond < 1 || c.MaxPacketsPerSecond > 10000 {
		return c, fmt.Errorf("max packets per second must be between 1 and 10000")
	}
	if c.Compression != "zlib" && c.Compression != "zstd" && c.Compression != "none" {
		return c, fmt.Errorf("compression must be zlib, zstd or none")
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	return c, nil
}

// ListenerFunc adapts a Transport config to Dragonfly's Config.Listeners hook.
func ListenerFunc(c Config) func(server.Config) (server.Listener, error) {
	return func(conf server.Config) (server.Listener, error) {
		if c.Log == nil {
			c.Log = conf.Log
		}
		c.resources = conf.Resources
		c.resourcesRequired = conf.ResourcesRequired
		c.allower = conf.Allower
		c.maxPlayers = conf.MaxPlayers
		return Listen(c)
	}
}

// Listen creates a persistent TCP listener that authenticates Transport v2 connections.
func Listen(c Config) (server.Listener, error) {
	var err error
	c, err = c.withDefaults()
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", c.Address)
	if err != nil {
		return nil, fmt.Errorf("listen for Transport: %w", err)
	}
	return newListener(l, c), nil
}
