package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Command arities include the verb.
var arity = map[string][2]int{
	"profiles": {1, 1}, "profile-preview": {2, 2}, "profile-apply": {4, 4},
	"statistics": {1, 1}, "observations": {1, 1}, "purge-observations": {1, 1},
	"list": {1, 1}, "rules": {1, 1}, "check": {2, 3}, "export": {2, 2}, "add": {4, 4}, "refresh": {2, 3},
	"enable": {2, 2}, "enable-profiles": {2, 2}, "disable": {2, 2}, "rollback": {2, 2}, "remove": {2, 2},
	"allow": {3, 5}, "deny": {3, 5}, "revoke": {3, 3},
}

// Execute implements both live and exclusive offline administration.
func (m *Manager) Execute(ctx context.Context, args []string) (any, error) {
	if len(args) == 0 {
		return nil, errors.New("missing command")
	}
	cmd := args[0]
	limits := arity[cmd]
	if len(args) < limits[0] || len(args) > limits[1] {
		return nil, errors.New("expected profiles, profile-preview FILE, profile-apply FILE REVISION SHA256, statistics, observations, purge-observations, list, rules, check DOMAIN [YYYY-MM-DDTHH:MM], add ID FORMAT LOCATION, refresh ID [SHA256], export|enable|enable-profiles|disable|remove|rollback ID, allow|deny DOMAIN exact|suffix [DURATION] [DAYS@HH:MM-HH:MM] or revoke DOMAIN exact|suffix")
	}
	return m.executeValidated(ctx, args)
}

func (m *Manager) executeValidated(ctx context.Context, args []string) (any, error) {
	cmd := args[0]
	switch cmd {
	case "profiles", "profile-preview", "profile-apply":
		return m.profileCommand(ctx, args)
	case "statistics":
		return m.store.Hours(ctx, time.Now())
	case "observations":
		return m.store.Observations(ctx, time.Now())
	case "purge-observations":
		return "purged", m.store.PurgeObservations(ctx)
	case "list":
		return m.Sources(), nil
	case "rules":
		return m.Rules(), nil
	case "check":
		return m.checkAt(args)
	case "export":
		return m.export(ctx, args[1])
	case "add":
		return "added (disabled)", m.add(ctx, args[1], args[2], args[3])
	case "refresh":
		return m.refreshCommand(ctx, args)
	case "deny", "allow", "revoke":
		return m.ruleCommand(ctx, args, 0)
	default:
		return "updated", m.change(ctx, cmd, args[1], 0)
	}
}

func (m *Manager) checkAt(args []string) (Decision, error) {
	name, err := Canonical(args[1])
	if err != nil {
		return Decision{}, err
	}
	now := time.Now().Unix()
	if len(args) == 3 {
		now, err = ParseTestTime(args[2])
		if err != nil {
			return Decision{}, err
		}
	}
	return m.Snapshot().Match(name, true, now), nil
}

func (m *Manager) refreshCommand(ctx context.Context, args []string) (any, error) {
	var approval string
	if len(args) == 3 {
		approval = args[2]
	}
	if err := m.refresh(ctx, args[1], approval); err != nil {
		return nil, err
	}
	return m.source(args[1])
}

// Rules returns unexpired rules, including those outside their windows, in domain order.
func (m *Manager) Rules() []Rule {
	rules := []Rule{}
	now := time.Now().Unix()
	for _, r := range m.Snapshot().rules {
		if r.Expires == 0 || r.Expires > now {
			rules = append(rules, r)
		}
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Domain+":"+rules[i].Scope < rules[j].Domain+":"+rules[j].Scope })
	return rules
}

func (m *Manager) ruleCommand(ctx context.Context, args []string, expected int64) (any, error) {
	rule := Rule{Domain: args[1], Scope: args[2], Action: args[0]}
	if len(args) == 5 || len(args) == 4 && strings.Contains(args[3], "@") {
		schedule := args[len(args)-1]
		if schedule == "" {
			return nil, errors.New("missing schedule")
		}
		if err := rule.SetSchedule(schedule); err != nil {
			return nil, err
		}
		args = args[:len(args)-1]
	}
	if len(args) == 4 {
		ttl, err := time.ParseDuration(args[3])
		if err != nil || ttl < time.Second {
			return nil, errors.New("expected a duration of at least one second")
		}
		rule.Expires = time.Now().Add(ttl).Unix()
	}
	if !rule.CanRun(time.Now().Unix()) {
		return nil, errors.New("rule expires before its first scheduled window")
	}
	return "updated", m.editRule(ctx, rule, expected)
}

type response struct {
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Listen must be called after acquiring the exclusive database lock. Only
// stale sockets may be replaced. The listener unlinks the socket on close.
func Listen(path string) (*net.UnixListener, error) {
	path += ".sock"
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("admin socket path already occupied")
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// Serve bounds both request size and concurrent local commands. Cancellation
// closes idle connections and waits for every transaction before returning.
func (m *Manager) Serve(ctx context.Context, l *net.UnixListener) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	slots := make(chan struct{}, 8)
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots; _ = conn.Close() }()
				closeOnStop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer closeOnStop()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				var args []string
				if err := json.NewDecoder(io.LimitReader(conn, 6*MaxProfileBytes+8192)).Decode(&args); err != nil {
					return
				}
				_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
				result, err := m.Execute(ctx, args)
				reply := response{Result: result}
				if err != nil {
					reply = response{Error: err.Error()}
				}
				_ = json.NewEncoder(conn).Encode(reply)
			}()
		default:
			_ = conn.Close()
		}
	}
}

// Call sends one operation to the running database owner.
func Call(ctx context.Context, path string, args []string) (any, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path+".sock")
	if err != nil {
		return nil, fmt.Errorf("connect to running service (use -offline only while stopped): %w", err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	if err = json.NewEncoder(conn).Encode(args); err != nil {
		return nil, err
	}
	var reply response
	decoder := json.NewDecoder(conn)
	decoder.UseNumber()
	if err = decoder.Decode(&reply); err != nil {
		return nil, err
	}
	if reply.Error != "" {
		return nil, errors.New(reply.Error)
	}
	return reply.Result, nil
}
