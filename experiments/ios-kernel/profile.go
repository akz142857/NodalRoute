package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

var unsupported = errors.New("outside lab profile")

// Accept a deliberately narrow subset of nr_ios_compile().config. Match the
// full canonical Rust envelope, including the terminal reject and DNS scope.
func labNode(data []byte) (map[string]any, uint16, error) {
	var raw map[string]any
	if len(data) > 16384 || json.Unmarshal(data, &raw) != nil {
		return nil, 0, unsupported
	}
	canonical, err := json.Marshal(raw)
	if err != nil || !bytes.Equal(data, canonical) {
		return nil, 0, unsupported
	}
	nodes, ok := raw["outbounds"].([]any)
	if !ok || len(nodes) != 1 {
		return nil, 0, unsupported
	}
	raw["outbounds"] = []any{}
	envelope, _ := json.Marshal(raw)
	digest := sha256.Sum256(envelope)
	if hex.EncodeToString(digest[:]) != "741f83a914b8b3bc2ee2a6cbfbc8524dc223cff2c3cb266f8034c5dd7ca7a9cc" {
		return nil, 0, unsupported
	}
	node, ok := nodes[0].(map[string]any)
	if !ok || node["tag"] != "probe" || node["server"] != "127.0.0.1" {
		return nil, 0, unsupported
	}
	port, ok := node["server_port"].(float64)
	if !ok || port < 1024 || port > 65535 || port != float64(uint16(port)) {
		return nil, 0, unsupported
	}
	return node, uint16(port), nil
}
