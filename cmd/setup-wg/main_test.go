package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dryaf/dnsfilter/lib"
)

func TestCreatePrivateConfig(t *testing.T) {
	sample := "../../config.yml"
	for _, network := range []string{"10.99.0.0/24", "10.99.0.2/32", "fd99::/64"} {
		dst := filepath.Join(t.TempDir(), "config.local.yml")
		if err := create(sample, dst, network); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(dst)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("private file %v, %v", info, err)
		}
		cfg, err := lib.ConfigFromFile(dst)
		if err != nil || len(cfg.AllowedClients) != 1 || cfg.AllowedClients[0] != network || cfg.Dashboard.Enabled || cfg.Database.Enabled || len(cfg.Whitelist) > 0 {
			t.Fatal("unexpected access defaults", err)
		}
		verifyNoOverwrite(t, sample, dst)
	}
}

func verifyNoOverwrite(t *testing.T, sample, dst string) {
	t.Helper()
	before, err := os.ReadFile(filepath.Clean(dst))
	if err != nil {
		t.Fatal(err)
	}
	if err := create(sample, dst, "10.2.0.0/16"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal("expected overwrite refusal")
	}
	after, err := os.ReadFile(filepath.Clean(dst))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing configuration changed")
	}
}

func TestSetupRejectsUnsafeInput(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "config.local.yml")
	for _, network := range []string{"", "not a network", "10.99.0.1/24", "0.0.0.0/0", "::/0", "127.0.0.1/32", "::ffff:10.99.0.1/128"} {
		if err := create("../../config.yml", dst, network); err == nil {
			t.Error(network)
		}
	}
	sample := filepath.Join(dir, "sample.yml")
	for _, input := range []string{"allowed_clients: [10.0.0.0/8]", "bad: [\nallowed_clients: []\n", "listen_addr: 0.0.0.0:53\nallowed_clients: []\nresolver_unfiltered: {addr: '127.0.0.1:53'}\nwhitelist: [example.org]\n"} {
		if err := os.WriteFile(sample, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if err := create(sample, dst, "10.99.0.0/24"); err == nil {
			t.Error(input)
		}
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || files[0].Name() != "sample.yml" {
		t.Fatal("invalid configuration published", files, err)
	}
}
