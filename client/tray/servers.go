package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// servers.json пишет генератор (client/out/servers.json): серверы и их маскировки, без секретов и адресов.
type serverInfo struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

func (m *monitor) serversPath() string {
	return filepath.Join(m.cfg.root, "client", "out", "servers.json")
}

// serversRaw — содержимое servers.json как есть; нет файла или он не JSON-массив — «[]».
func (m *monitor) serversRaw() json.RawMessage {
	b, err := os.ReadFile(m.serversPath())
	if err != nil || !json.Valid(b) || !strings.HasPrefix(strings.TrimSpace(string(b)), "[") {
		return json.RawMessage("[]")
	}
	return json.RawMessage(b)
}

func maskTitle(mask string) string {
	switch mask {
	case "udp":
		return "UDP"
	case "tcp":
		return "TCP 443"
	}
	return mask
}

// chanLabel — «Сервер Нидерланды · TCP 443» вместо «nl1/tcp».
func (m *monitor) chanLabel(name string) string {
	id, mask, ok := strings.Cut(name, "/")
	if !ok {
		return name
	}
	label := id
	var list []serverInfo
	if json.Unmarshal(m.serversRaw(), &list) == nil {
		for _, s := range list {
			if s.ID == id && s.Label != "" {
				label = s.Label
			}
		}
	}
	return "Сервер " + label + " · " + maskTitle(mask)
}

// inTunNet — адрес из служебной сети туннеля 10.73.0.0/16 (любой сервер).
func inTunNet(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && tunNet.Contains(a)
}
