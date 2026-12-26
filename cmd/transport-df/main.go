package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/df-mc/dragonfly/server"
	"github.com/pelletier/go-toml"
	souhidf "github.com/souhiac/souhi-df"
	"github.com/souhiac/transport-df/transport"
)

type fileConfig struct {
	Address                 string `toml:"address"`
	SecretEnv               string `toml:"secret-env"`
	HandshakeTimeoutSeconds int    `toml:"handshake-timeout-seconds"`
	SpawnTimeoutSeconds     int    `toml:"spawn-timeout-seconds"`
	MaxFrameBytes           int    `toml:"max-frame-bytes"`
	MaxClientDataBytes      int    `toml:"max-client-data-bytes"`
	MaxPacketsPerSecond     int    `toml:"max-packets-per-second"`
	Compression             string `toml:"compression"`
	EnableSouhi             bool   `toml:"enable-souhi"`
}

func main() {
	log := slog.Default()
	path := envOr("TRANSPORT_CONFIG", "transport.toml")
	file, err := readTransportConfig(path)
	if err != nil {
		log.Error("read Transport config", "error", err)
		os.Exit(1)
	}
	secret := os.Getenv(file.SecretEnv)
	listenerConfig := transport.Config{
		Address:             file.Address,
		Secret:              secret,
		MaxFrameBytes:       file.MaxFrameBytes,
		MaxClientDataBytes:  file.MaxClientDataBytes,
		MaxPacketsPerSecond: file.MaxPacketsPerSecond,
		Compression:         file.Compression,
		Log:                 log,
	}
	if file.HandshakeTimeoutSeconds > 0 {
		listenerConfig.HandshakeTimeout = time.Duration(file.HandshakeTimeoutSeconds) * time.Second
	}
	if file.SpawnTimeoutSeconds > 0 {
		listenerConfig.SpawnTimeout = time.Duration(file.SpawnTimeoutSeconds) * time.Second
	}

	dragonflyConfig, err := readDragonflyConfig(log)
	if err != nil {
		log.Error("read Dragonfly config", "error", err)
		os.Exit(1)
	}
	conf, err := dragonflyConfig.Config(log)
	if err != nil {
		log.Error("prepare Dragonfly config", "error", err)
		os.Exit(1)
	}
	// This server is a proxy backend. Keep the public RakNet listener disabled so
	// all players enter through the authenticated Transport listener.
	var bridge souhidf.Bridge
	open := transport.ListenerFunc(listenerConfig)
	if file.EnableSouhi {
		open = bridge.Wrap(open)
		log.Info("Enabled Souhi-DF for the authenticated Transport listener")
	}
	conf.Listeners = []func(server.Config) (server.Listener, error){open}
	srv := conf.New()
	srv.CloseOnProgramEnd()
	srv.Listen()
	for p := range srv.Accept() {
		if file.EnableSouhi && !bridge.Attach(p) {
			p.Disconnect("Souhi connection unavailable.")
		}
	}
}

func readTransportConfig(path string) (fileConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return fileConfig{}, fmt.Errorf("read %s: %w (copy transport.example.toml to this path)", path, err)
	}
	var c fileConfig
	if err := toml.Unmarshal(b, &c); err != nil {
		return fileConfig{}, fmt.Errorf("decode %s: %w", path, err)
	}
	if strings.TrimSpace(c.SecretEnv) == "" {
		return fileConfig{}, errors.New("transport.secret-env must name the environment variable containing the shared key")
	}
	if strings.TrimSpace(os.Getenv(c.SecretEnv)) == "" {
		return fileConfig{}, fmt.Errorf("required secret environment variable %s is empty", c.SecretEnv)
	}
	return c, nil
}

func readDragonflyConfig(log *slog.Logger) (server.UserConfig, error) {
	path := envOr("DRAGONFLY_CONFIG", "config.toml")
	config := server.DefaultConfig()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		b, err = toml.Marshal(config)
		if err != nil {
			return config, fmt.Errorf("encode default Dragonfly config: %w", err)
		}
		if err = os.WriteFile(path, b, 0600); err != nil {
			return config, fmt.Errorf("write default Dragonfly config: %w", err)
		}
		log.Info("Created default Dragonfly configuration", "path", path)
	} else if err != nil {
		return config, err
	}
	if err := toml.Unmarshal(b, &config); err != nil {
		return config, fmt.Errorf("decode Dragonfly config: %w", err)
	}
	return config, nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
