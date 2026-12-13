package policy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

func matchFormat(format string) string {
	switch format {
	case "domains", "hosts":
		return "domains"
	case "wildcard", "adblock":
		return "wildcard"
	}
	return ""
}

type listParser struct {
	seen            map[string]bool
	names           []string
	count, declared int
}

func parse(ctx context.Context, r io.Reader, format string) (candidate, error) {
	if matchFormat(format) == "" {
		return candidate{}, errors.New("unsupported format")
	}
	h := sha256.New()
	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	reader := bufio.NewReaderSize(io.TeeReader(limited, h), maxLine)
	parser := listParser{seen: make(map[string]bool)}
	for lineNo := 1; ; lineNo++ {
		if err := ctx.Err(); err != nil {
			return candidate{}, err
		}
		raw, err := reader.ReadSlice('\n')
		if limited.N <= 0 || err == bufio.ErrBufferFull {
			return candidate{}, errors.New("list exceeds byte or line limit")
		}
		if err == io.EOF && len(raw) == 0 {
			break
		}
		if err != nil {
			return candidate{}, errors.New("list truncated or missing final newline")
		}
		if err := parser.line(strings.TrimSpace(string(raw)), format); err != nil {
			return candidate{}, fmt.Errorf("invalid %s entry on line %d: %w", format, lineNo, err)
		}
	}
	if err := validateCount(parser.count, parser.declared); err != nil {
		return candidate{}, err
	}
	return candidate{names: parser.names, checksum: fmt.Sprintf("%x", h.Sum(nil))}, nil
}

func validateCount(n, declared int) error {
	if n == 0 || declared != 0 && declared != n {
		return errors.New("empty list or declared count mismatch")
	}
	return nil
}

func (p *listParser) line(line, format string) error {
	if rest, ok := strings.CutPrefix(line, "# Number of entries:"); ok {
		count, err := strconv.Atoi(strings.TrimSpace(rest))
		if err != nil || count <= 0 || p.declared != 0 && p.declared != count {
			return errors.New("invalid entry count")
		}
		p.declared = count
		return nil
	}
	if line == "" {
		return nil
	}
	if format == "adblock" {
		return p.adblock(line)
	}
	if strings.HasPrefix(line, "#") {
		return nil
	}
	switch format {
	case "hosts":
		return p.hosts(line)
	case "wildcard":
		line = strings.TrimPrefix(line, "*.")
	}
	return p.domain(line)
}

// Count names before deduplication so a duplicate-heavy file cannot bypass
// the limit. The format never enables address rewriting or allow rules.
func (p *listParser) domain(raw string) error {
	p.count++
	if p.count > maxEntries {
		return errors.New("too many entries")
	}
	name, err := Canonical(raw)
	if err != nil {
		return err
	}
	if !p.seen[name] {
		p.seen[name] = true
		p.names = append(p.names, name)
	}
	return nil
}

func (p *listParser) hosts(line string) error {
	row, _, _ := strings.Cut(line, "#")
	values := strings.Fields(row)
	if len(values) < 2 {
		return errors.New("expected a blocking address and one or more domains")
	}
	switch values[0] {
	case "0.0.0.0", "127.0.0.1", "::", "::1":
	default:
		return errors.New("only 0.0.0.0, 127.0.0.1, :: and ::1 are supported")
	}
	for _, raw := range values[1:] {
		if err := p.domain(raw); err != nil {
			return err
		}
	}
	return nil
}

func (p *listParser) adblock(line string) error {
	if strings.HasPrefix(line, "!") || line == "[Adblock Plus 2.0]" {
		return nil
	}
	domain, prefix := strings.CutPrefix(line, "||")
	domain, suffix := strings.CutSuffix(domain, "^")
	if !prefix || !suffix {
		return errors.New("expected ||domain^ without exceptions or modifiers")
	}
	return p.domain(domain)
}
