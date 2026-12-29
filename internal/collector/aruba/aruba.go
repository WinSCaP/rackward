// Package aruba reads an Aruba Instant cluster over SSH (decision 0175), for
// what its SNMP agent doesn't have (decision 0174, collector/snmp): the
// configuration, the access points' own logs, and what each one is plugged into.
//
// Read-only: only the show commands in commands are ever sent, and the guide
// uses Instant's View Only account.
package aruba

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/config"
	"github.com/Bestbow35/rackward/internal/model"
)

// Kind is the collector type name.
const Kind = "aruba_ssh"

// The commands Rackward sends, and nothing else.
const (
	cmdAPs    = "show aps"
	cmdConfig = "show running-config"
	cmdLog    = "show log system"
	cmdLLDP   = "show ap debug lldp neighbor"
	cmdLLDP0  = "show ap debug lldp neighbor interface eth0 detail"
	cmdLLDP1  = "show ap debug lldp neighbor interface eth1 detail"
)

var commands = []string{cmdAPs, cmdConfig, cmdLog, cmdLLDP, cmdLLDP0, cmdLLDP1}

var lldpDetails = []struct{ port, cmd string }{{"eth0", cmdLLDP0}, {"eth1", cmdLLDP1}}

// How many access points are read at once.
const readers = 4

// Raw files.
const (
	FileAPs     = "show/aps.txt"
	FileConfig  = "show/running-config.txt" // secrets masked at fetch
	FileMissing = "_missing.txt"
)

func init() {
	collector.RegisterParser(Kind, Parse)
	collector.Register(Kind, func(cfg *config.Config, log *slog.Logger) ([]collector.Collector, error) {
		var out []collector.Collector
		for _, c := range cfg.Collectors.ArubaSSH {
			if !c.Enabled {
				continue
			}
			x, err := New(c, log)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.Name, err)
			}
			out = append(out, x)
		}
		return out, nil
	})
}

// Collector reads one cluster, at its virtual controller's address or its
// conductor's own.
type Collector struct {
	name, host, port string
	user, password   string
	hostKeys         []ssh.PublicKey
	insecure         bool
	now              func() time.Time

	// Every login is a line in the access point's log, so a cycle's visit also
	// brings the logs, and FetchLogs uses that instead of logging in again.
	mu     sync.Mutex
	last   *visit
	logsAt time.Time // the visit whose logs FetchLogs returned last
}

// visit is what one login to every access point brought back.
type visit struct {
	at      time.Time
	aps     string
	config  string // masked
	missing []string
	// By address. An access point that couldn't be read is in unread instead.
	logs, lldp map[string]string
	unread     []string
}

// New builds a collector from its config entry.
func New(c config.ArubaSSH, log *slog.Logger) (*Collector, error) {
	if log == nil {
		log = slog.Default()
	}
	t := strings.TrimSpace(c.Target)
	if t == "" {
		return nil, errors.New("aruba_ssh: target is empty")
	}
	host, port, err := net.SplitHostPort(t)
	if err != nil {
		host, port = strings.Trim(t, "[]"), "22"
	}
	keys, err := parseHostKeys(c.HostKey)
	if err != nil {
		return nil, fmt.Errorf("aruba_ssh: host_key: %w", err)
	}
	if c.Insecure {
		log.Warn("SSH host key verification is disabled", "collector", c.Name)
	}
	return &Collector{name: c.Name, host: host, port: port, user: c.Username, password: c.Password,
		hostKeys: keys, insecure: c.Insecure, now: time.Now}, nil
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return c.name }

// Kind implements collector.Collector.
func (c *Collector) Kind() string { return Kind }

// Collect implements collector.Collector.
func (c *Collector) Collect(ctx context.Context) (*collector.Snapshot, error) {
	raw, err := c.Fetch(ctx)
	if err != nil {
		return nil, err
	}
	return c.Parse(raw)
}

// Fetch implements collector.Fetcher.
func (c *Collector) Fetch(ctx context.Context) (collector.Raw, error) {
	v, err := c.visit(ctx)
	if err != nil {
		return nil, err
	}
	raw := collector.Raw{FileAPs: []byte(v.aps)}
	if v.config != "" {
		raw[FileConfig] = []byte(v.config)
	}
	for ip, text := range v.lldp {
		raw[LLDPFile(ip)] = []byte(text)
	}
	if missing := slices.Concat(v.missing, v.unread); len(missing) > 0 {
		raw[FileMissing] = []byte(strings.Join(missing, "\n") + "\n")
	}
	return raw, nil
}

// visit logs in once to every access point: the conductor has the cluster's
// list and configuration, and each has its own log and neighbours.
func (c *Collector) visit(ctx context.Context) (*visit, error) {
	v, err := c.visitConductor(ctx)
	if err != nil {
		return nil, err
	}
	c.visitMembers(ctx, v)
	c.mu.Lock()
	c.last = v
	c.mu.Unlock()
	return v, nil
}

func (c *Collector) visitConductor(ctx context.Context) (*visit, error) {
	s, err := c.dial(ctx, c.host)
	if err != nil {
		return nil, err
	}
	defer s.close()
	v := &visit{at: c.now(), logs: map[string]string{}, lldp: map[string]string{}}
	if v.aps, err = s.run(cmdAPs); err != nil {
		return nil, err
	}
	// Twice: see maskConfig.
	first, err := s.run(cmdConfig)
	if err != nil {
		return nil, err
	}
	second, err := s.run(cmdConfig)
	if err != nil {
		return nil, err
	}
	if v.config, err = maskConfig(first, second); err != nil {
		v.missing = append(v.missing, cmdConfig+": "+err.Error())
	}
	self := c.self(v.aps)
	if v.logs[self], v.lldp[self], err = s.readOwn(); err != nil {
		return nil, err
	}
	return v, nil
}

// self is the address of the access point that answers as the conductor.
func (c *Collector) self(aps string) string {
	for _, a := range parseAPs(aps) {
		if a.conductor {
			return a.ip
		}
	}
	return c.host
}

// readOwn reads what each access point only knows about itself.
func (s *session) readOwn() (log, lldp string, err error) {
	if lldp, err = s.readLLDP(); err != nil {
		return "", "", err
	}
	log, err = s.run(cmdLog)
	return log, lldp, err
}

// visitMembers reads the other access points. One that can't be read is named
// in v.unread and doesn't keep the others from being read.
func (c *Collector) visitMembers(ctx context.Context, v *visit) {
	self := c.self(v.aps)
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, readers)
	for _, a := range parseAPs(v.aps) {
		if a.ip == self {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			log, lldp, err := c.readMember(ctx, a.ip)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				v.unread = append(v.unread, fmt.Sprintf("log and neighbours of %s: %v", a.name, err))
				return
			}
			v.logs[a.ip], v.lldp[a.ip] = log, lldp
		})
	}
	wg.Wait()
	slices.Sort(v.unread)
}

func (c *Collector) readMember(ctx context.Context, ip string) (log, lldp string, err error) {
	s, err := c.dial(ctx, ip)
	if err != nil {
		return "", "", err
	}
	defer s.close()
	return s.readOwn()
}

// Parse implements collector.Fetcher.
func (c *Collector) Parse(raw collector.Raw) (*collector.Snapshot, error) { return Parse(c.name, raw) }

// Parse turns the commands' output into a snapshot.
func Parse(name string, raw collector.Raw) (*collector.Snapshot, error) {
	aps, ok := raw[FileAPs]
	if !ok {
		return nil, fmt.Errorf("aruba_ssh: %s missing", FileAPs)
	}
	snap := collector.NewSnapshot(name, Kind)
	for _, l := range strings.Split(strings.TrimSpace(string(raw[FileMissing])), "\n") {
		if l != "" {
			snap.Warnf("%s", l)
		}
	}
	text := string(raw[FileConfig])
	list := parseAPs(string(aps))
	if len(list) == 0 {
		snap.Warnf("%s lists no access points: is this address the conductor's?", cmdAPs)
	}
	for _, a := range list {
		// Yields: SNMP and controllers know more about the same access point.
		snap.Devices = append(snap.Devices, model.Device{Key: a.key(), Kind: model.KindAP, Name: a.name, Vendor: "Aruba",
			Model: a.model, Serial: a.serial, OS: "Aruba Instant", OSVersion: configVersion(text), MgmtIP: a.ip,
			Status: model.StatusUp, Yields: true, Source: Kind})
		snap.Addresses = append(snap.Addresses, model.Address{DeviceKey: a.key(), IP: a.ip, Source: Kind})
		addPorts(snap, &a, string(raw[LLDPFile(a.ip)]))
	}
	addConfig(snap, text)
	return snap, nil
}
