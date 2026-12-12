package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dryaf/dnsfilter/lib"
)

func TestSetupCommands(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	config := "listen_addr: 0.0.0.0:53\nallowed_clients: [10.99.0.0/24]\nresolver_unfiltered: {protocol: udp, addr: '127.0.0.1:5353'}\ndatabase: {enabled: true, path: " + dir + "/state/dns.db}\n"
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"-checkSetup", "-wg", "-localDNS", "-peer", "10.99.0.2"}, {"-checkGateway", "-peer", "10.99.0.2"}} {
		if err := runMain(append([]string{"-configFile", path}, args...)); err != nil {
			t.Fatal(args, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
		t.Fatal("review created production state", err)
	}
	for _, args := range [][]string{{"-checkSetup", "-checkGateway"}, {"-checkSetup", "-checkConfig"}, {"-checkSetup", "-peer", "10.99.2.3"}, {"-checkGateway", "-admin", "list"}, {"-checkGateway", "-offline"}, {"-localDNS"}, {"-peer", "10.99.0.2"}, {"-checkSetup", "unused"}} {
		if err := runMain(append([]string{"-configFile", path}, args...)); err == nil {
			t.Error(args)
		}
	}
	if err := os.WriteFile(path, []byte(config+"filter_ads: true\nblocklists: {mode: local}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runMain([]string{"-configFile", path, "-checkSetup"}); err != nil {
		t.Fatal(err)
	}
	if err := runMain([]string{"-configFile", path, "-checkGateway"}); err == nil || !strings.Contains(err.Error(), "refresh and enable") {
		t.Fatal(err)
	}
}

func TestLocalReviewSummary(t *testing.T) {
	var out bytes.Buffer
	if err := reviewSetup(&out, "../config.yml", "", lib.SetupChecks{}); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); !strings.Contains(s, "Local review only") || !strings.Contains(s, "loopback") || !strings.Contains(s, "ad filtering upstream") {
		t.Fatal(s)
	}
}
