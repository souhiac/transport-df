package transport

import (
	"bytes"
	"compress/zlib"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

var errorsInvalidClientData = errors.New("invalid or oversized compressed client data")

func decompressClientData(data []byte, max int) ([]byte, error) {
	r, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("decompress forwarded client data: %w", err)
	}
	defer r.Close()
	decoded, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if err != nil {
		return nil, fmt.Errorf("decompress forwarded client data: %w", err)
	}
	if len(decoded) > max {
		return nil, errorsInvalidClientData
	}
	if !json.Valid(decoded) {
		return nil, fmt.Errorf("forwarded client data is not valid JSON")
	}
	return decoded, nil
}
