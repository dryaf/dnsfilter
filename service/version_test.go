package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"runtime"
	"strings"
	"testing"

	"github.com/dryaf/dnsfilter/internal/storage"
)

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := printVersion(&out, true); err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := json.Unmarshal(out.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"version": strings.TrimSpace(releaseVersion), "os": runtime.GOOS, "arch": runtime.GOARCH, "go_version": runtime.Version(), "schema_version": float64(storage.SchemaVersion)}
	for key, value := range want {
		if data[key] != value {
			t.Errorf("%s = %v, want %v", key, data[key], value)
		}
	}
	out.Reset()
	if err := printVersion(&out, false); err != nil || !strings.HasPrefix(out.String(), "dnsfilter "+buildVersion().Version+" ") {
		t.Fatalf("version output %q, err %v", out.String(), err)
	}
}

func TestRejectAmbiguousInvocations(t *testing.T) {
	for _, args := range [][]string{
		{"-version", "-service", "start"}, {"-version", "-doctor"}, {"-version", "-probe"},
		{"-version", "-admin", "list"}, {"-version", "-configFile", "missing"},
		{"-version", "-wg"}, {"-version", "extra"}, {"-checkConfig", "extra"}, {"version"},
	} {
		var o options
		flags := flag.NewFlagSet("dnsfilter", flag.ContinueOnError)
		o.register(flags)
		if err := flags.Parse(args); err != nil {
			t.Fatal(err)
		}
		if err := o.validate(flags.Args()); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
