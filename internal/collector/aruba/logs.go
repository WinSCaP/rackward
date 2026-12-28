package aruba

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/logs/logparse"
	"github.com/Bestbow35/rackward/internal/model"
)

// Raw log files. Each access point keeps a log of its own, in memory.
const (
	FileClock = "logs/clock.txt" // the config's clock lines: log times are local
	FileNow   = "logs/now.txt"   // when it was read: log times have no year
	dirLogs   = "logs/ap"
)

// LogFile is one access point's log.
func LogFile(ip string) string { return path.Join(dirLogs, ip+".txt") }

const (
	// A visit younger than this still counts: a cycle brings a new one every
	// 5 minutes (schedule.discovery's default).
	visitAge = 6 * time.Minute
	// How many access points are read at once.
	logReaders = 4
)

// FetchLogs implements collector.LogReader. It is asked every minute, but
// logs in only after a new visit to the conductor, or when there was none
// for a while: each login is itself a line or two in the log. Instant can't
// filter by time; entries already stored are skipped by their key.
func (c *Collector) FetchLogs(ctx context.Context, _ time.Time) (collector.Raw, error) {
	c.mu.Lock()
	v, done, note := c.last, c.logsAt, c.logsNote
	c.mu.Unlock()
	if v == nil || c.now().Sub(v.at) > visitAge {
		var err error
		if v, err = c.visit(ctx); err != nil {
			return nil, err
		}
	}
	raw := collector.Raw{}
	if !v.at.Equal(done) {
		if v.config == "" {
			return nil, errors.New("aruba_ssh: the configuration, which has the time zone of the log, wasn't read")
		}
		raw[FileNow] = []byte(v.at.UTC().Format(time.RFC3339))
		raw[FileClock] = []byte(clockLines(v.config))
		note = c.memberLogs(ctx, v, raw)
		c.mu.Lock()
		c.logsAt, c.logsNote = v.at, note
		c.mu.Unlock()
	}
	if note != "" {
		raw[FileMissing] = []byte(note + "\n")
	}
	return raw, nil
}

// memberLogs adds the conductor's log and reads the other access points'.
// One that can't be read is named in the note it returns.
func (c *Collector) memberLogs(ctx context.Context, v *visit, raw collector.Raw) string {
	aps := parseAPs(v.aps)
	self := c.host
	if i := slices.IndexFunc(aps, func(a ap) bool { return a.conductor }); i >= 0 {
		self = aps[i].ip
	}
	raw[LogFile(self)] = []byte(v.log)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var notes []string
	slots := make(chan struct{}, logReaders)
	for _, a := range aps {
		if a.ip == self {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			text, err := c.readLog(ctx, a.ip)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				notes = append(notes, fmt.Sprintf("log of %s: %v", a.name, err))
				return
			}
			raw[LogFile(a.ip)] = []byte(text)
		})
	}
	wg.Wait()
	slices.Sort(notes)
	return strings.Join(notes, "\n")
}

func (c *Collector) readLog(ctx context.Context, ip string) (string, error) {
	s, err := c.dial(ctx, ip)
	if err != nil {
		return "", err
	}
	defer s.close()
	return s.run(cmdLog)
}

// ParseLogs implements collector.LogReader. Rackward's own logins are left out.
func (c *Collector) ParseLogs(raw collector.Raw) ([]model.LogEntry, error) {
	es, err := ParseLogs(raw)
	return slices.DeleteFunc(es, func(e model.LogEntry) bool {
		return e.Action == "ssh_login" && e.Actor == c.user
	}), err
}

// logLine: `Dec 28 20:17:20  cli[9821]: <341126> <WARN> |AP ap-1@10.0.0.2 cli|  User: …`
var logLine = regexp.MustCompile(`^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)\s+([^\s\[:]+)(?:\[\d+\])?:\s+<(\d+)>\s+<([A-Z]+)>\s+(?:\|(?:AP )?(.*?)@(\S+) \S*?\|)?\s*(.*)$`)

var severities = map[string]model.Severity{"EMRG": model.SevCritical, "ALRT": model.SevCritical, "CRIT": model.SevCritical,
	"ERRS": model.SevError, "WARN": model.SevWarning, "NOTI": model.SevNotice, "INFO": model.SevInfo, "DBUG": model.SevDebug}

// routine is written every five minutes for as long as Aruba Activate is off,
// which is a setting (activate-disable), not a problem.
const routine = "isc_test_check: activate access disabled"

// ParseLogs turns the access points' logs into entries.
func ParseLogs(raw collector.Raw) ([]model.LogEntry, error) {
	if len(raw[FileNow]) == 0 {
		return nil, nil // nothing new was read
	}
	now, err := time.Parse(time.RFC3339, strings.TrimSpace(string(raw[FileNow])))
	if err != nil {
		return nil, fmt.Errorf("aruba_ssh %s: %w", FileNow, err)
	}
	clk, err := parseClock(string(raw[FileClock]))
	if err != nil {
		return nil, fmt.Errorf("aruba_ssh %s: %w", FileClock, err)
	}
	var out []model.LogEntry
	for _, f := range raw.Files() {
		if path.Dir(f) == dirLogs {
			out = append(out, parseLog(string(raw[f]), strings.TrimSuffix(path.Base(f), ".txt"), now, clk)...)
		}
	}
	return out, nil
}

func parseLog(text, ip string, now time.Time, clk clock) []model.LogEntry {
	var out []model.LogEntry
	for _, l := range strings.Split(text, "\n") {
		m := logLine.FindStringSubmatch(strings.TrimRight(l, " \t\r"))
		if m == nil || m[7] == "" || m[7] == routine { // an old line can be cut off where the buffer wraps
			continue
		}
		ts, ok := clk.time(m[1], now)
		if !ok {
			continue
		}
		e := model.LogEntry{TS: ts, Severity: severities[m[4]], Host: m[5], HostIP: ip, App: m[2], Message: m[7],
			Attrs: map[string]any{"id": m[3]}}
		if e.Severity == "" {
			e.Severity = model.SevInfo
		}
		logparse.Classify(e.App, e.Message).Apply(&e)
		if e.Severity == model.SevDebug {
			continue
		}
		h := fnv.New64a()
		_, _ = h.Write([]byte(ip + "|" + e.App + "|" + e.Message))
		e.Key = strconv.FormatInt(ts.Unix(), 36) + ":" + strconv.FormatUint(h.Sum64(), 36)
		out = append(out, e)
	}
	// An SSH client first asks which ways to log in there are, and Instant
	// logs that as a failed login right before the one that succeeds.
	return slices.DeleteFunc(slices.Clone(out), func(e model.LogEntry) bool {
		return e.Action == "ssh_failed" && slices.ContainsFunc(out, func(x model.LogEntry) bool {
			d := x.TS.Sub(e.TS)
			return x.Action == "ssh_login" && x.Actor == e.Actor && d >= 0 && d <= 2*time.Second
		})
	})
}
