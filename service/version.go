package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/dryaf/dnsfilter/internal/storage"
)

//go:embed VERSION
var releaseVersion string

type versionInfo struct {
	Version       string `json:"version"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	GoVersion     string `json:"go_version"`
	SchemaVersion int    `json:"schema_version"`
	Revision      string `json:"revision,omitempty"`
	Modified      *bool  `json:"modified,omitempty"`
}

func buildVersion() versionInfo {
	info := versionInfo{
		Version: strings.TrimSpace(releaseVersion), OS: runtime.GOOS, Arch: runtime.GOARCH,
		GoVersion: runtime.Version(), SchemaVersion: storage.SchemaVersion,
	}
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range build.Settings {
			switch setting.Key {
			case "vcs.revision":
				info.Revision = setting.Value
			case "vcs.modified":
				modified := setting.Value == "true"
				info.Modified = &modified
			}
		}
	}
	return info
}

func printVersion(w io.Writer, asJSON bool) error {
	info := buildVersion()
	if asJSON {
		return json.NewEncoder(w).Encode(info)
	}
	source := info.Revision
	if source == "" {
		source = "unknown revision"
	}
	if info.Modified != nil && *info.Modified {
		source += " (modified)"
	}
	_, err := fmt.Fprintf(w, "dnsfilter %s %s/%s %s schema %d %s\n", info.Version, info.OS, info.Arch, info.GoVersion, info.SchemaVersion, source)
	return err
}
