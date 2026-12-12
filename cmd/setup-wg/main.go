// Command setup-wg creates a private WireGuard configuration from the shipped sample.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/dryaf/dnsfilter/lib"
)

func main() {
	if err := create("config.yml", "config.local.yml", os.Getenv("WG_NETWORK")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Created config.local.yml with DNS access for", os.Getenv("WG_NETWORK"))
	fmt.Println("Review with make check WG=yes and run make preflight WG=yes before deploying.")
}

func create(sample, output, network string) error {
	p, err := netip.ParsePrefix(network)
	if err != nil || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() || p.Bits() == 0 {
		return errors.New("set WG_NETWORK to your actual peer CIDR, for example make setup-wg WG_NETWORK=10.99.0.0/24")
	}
	if p != p.Masked() {
		return fmt.Errorf("use WG_NETWORK=%s for the network or %s/%d for a single peer", p.Masked(), p.Addr(), p.Addr().BitLen())
	}
	data, err := os.ReadFile(filepath.Clean(sample))
	if err != nil {
		return err
	}
	key := []byte("\nallowed_clients: []\n")
	if bytes.Count(data, key) != 1 {
		return errors.New("config.yml has customized access settings. Copy and review them manually")
	}
	data = bytes.Replace(data, key, []byte("\nallowed_clients: ["+p.String()+"]\n"), 1)
	return publish(data, output)
}

func publish(data []byte, output string) (err error) {
	// Publish only a complete, validated file. Hard linking fails if output
	// already exists, including when another setup process won the race.
	tmp, err := os.CreateTemp(filepath.Dir(output), ".setup-wg-*")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.Remove(tmp.Name())) }()
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	cfg, err := lib.ConfigFromFile(tmp.Name())
	if err != nil {
		return err
	}
	if err = cfg.Validate(); err != nil {
		return err
	}
	if cfg.Dashboard.Enabled || cfg.Database.Enabled || len(cfg.Whitelist) > 0 {
		return errors.New("config.yml has custom web, storage or whitelist settings. Review and copy it manually")
	}
	if _, err = cfg.CheckSetup(lib.SetupChecks{WireGuard: true, LocalDNS: true}); err != nil {
		return err
	}
	if err = os.Link(tmp.Name(), output); errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists. Review it with make check WG=yes. No files replaced", output)
	}
	return err
}
