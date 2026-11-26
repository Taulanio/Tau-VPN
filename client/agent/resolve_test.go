package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceLines(t *testing.T) {
	d := t.TempDir()
	cfg := filepath.Join(d, "config.yaml")
	in := "  - name: \"nl1/awg\"\n    server: 203.0.113.1\n  - name: \"de1/tcp\"\n    server: 203.0.113.10   # другой\n" +
		"    server: 10.73.19.1\n    servername: tunnel.example.com\n"
	_ = os.WriteFile(cfg, []byte(in), 0o600)
	if err := replaceLines(cfg, "server:", "203.0.113.1", "198.51.100.7", "t"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(cfg)
	want := "  - name: \"nl1/awg\"\n    server: 198.51.100.7\n  - name: \"de1/tcp\"\n    server: 203.0.113.10   # другой\n" +
		"    server: 10.73.19.1\n    servername: tunnel.example.com\n"
	if string(b) != want {
		t.Fatalf("получено:\n%s", b)
	}
	env := filepath.Join(d, "server.env")
	_ = os.WriteFile(env, []byte("IPV4=203.0.113.1\r\nDOMAIN=tunnel.example.com\r\n"), 0o600)
	if err := replaceLines(env, "IPV4=", "203.0.113.1", "198.51.100.7", "t"); err != nil {
		t.Fatal(err)
	}
	if v := configValueEnv(env, "IPV4"); v != "198.51.100.7" {
		t.Fatalf("IPV4=%q", v)
	}
	if err := replaceLines(env, "IPV4=", "203.0.113.99", "198.51.100.8", "t2"); err == nil {
		t.Fatal("нет ошибки для отсутствующего адреса")
	}
}
