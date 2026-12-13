// Command dnsfilter serves DNS and manages the gateway policy.
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kardianos/service"

	"github.com/dryaf/dnsfilter/lib"
)

var (
	// These are function variables to allow for mocking in tests.
	serviceNew     = service.New
	serviceControl = service.Control

	// newFilter creates the filter instance. It's a variable for mocking.
	newFilter = func(configFile, listenAddr string) (lib.Proxy, error) {
		return lib.NewDNSFilter(configFile, listenAddr)
	}
)

var serviceConfig = &service.Config{
	Name:        "dns-filter",
	DisplayName: "dns-filter",
	Description: "This is a DNS-Server that filters malware, porn and ads.",
	UserName:    "dnsfilter",
	Arguments:   []string{"-configFile", "/etc/dnsfilter.yml"},
}

func main() {
	// main is the untestable entry point. All logic is in runMain.
	if err := runMain(os.Args[1:]); err != nil {
		slog.Error("fatal error", "err", err)
		os.Exit(1)
	}
}

func runService(configFile, listenAddr, action string, wg bool) error {
	config := *serviceConfig
	if wg {
		config.Dependencies = []string{"After=network-online.target", "After=wg-quick@wg0.service", "Requires=wg-quick@wg0.service"}
	} else {
		config.Dependencies = []string{"After=network-online.target"}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	prg := &program{
		configFile: configFile,
		listenAddr: listenAddr,
		ctx:        ctx,
	}
	// Linux service backends normally wait only for a signal. Also wake them
	// when DNS stops, so Stop can return its error to main and the supervisor.
	config.Option = service.KeyValue{"RunWait": prg.wait}
	s, err := serviceNew(prg, &config)
	if err != nil {
		return err
	}

	if action != "" {
		return serviceControl(s, action)
	}

	return s.Run()
}

type program struct {
	configFile string
	listenAddr string
	ctx        context.Context
	cancel     context.CancelFunc
	done       chan struct{}
	runErr     error
}

func (p *program) Start(s service.Service) error {
	filter, err := newFilter(p.configFile, p.listenAddr)
	if err != nil {
		return err
	}
	parent := p.ctx
	if parent == nil {
		parent = context.Background()
	}
	p.ctx, p.cancel = context.WithCancel(parent)
	p.done = make(chan struct{})
	go func() {
		p.runErr = filter.RunContext(p.ctx)
		if p.runErr == nil && p.ctx.Err() == nil {
			p.runErr = errors.New("DNS filter stopped unexpectedly")
		}
		close(p.done)
	}()
	return nil
}

func (p *program) wait() {
	select {
	case <-p.ctx.Done():
	case <-p.done:
	}
}

func (p *program) Stop(s service.Service) error {
	if p.cancel == nil {
		return nil
	}
	p.cancel()
	select {
	case <-p.done:
		return p.runErr
	case <-time.After(6 * time.Second):
		return errors.New("timed out stopping DNS filter")
	}
}
