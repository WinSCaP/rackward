package aruba

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/config"
	"github.com/Bestbow35/rackward/internal/configs"
	"github.com/Bestbow35/rackward/internal/correlate"
	"github.com/Bestbow35/rackward/internal/model"
)

const fixture = "../../../testdata/aruba_ssh/synthetic-8.13"

func readFixture(t *testing.T) collector.Raw {
	t.Helper()
	raw, err := collector.ReadRaw(fixture)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParse(t *testing.T) {
	snap, err := Parse("aruba-ssh", readFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Devices) != 3 || len(snap.Warnings) != 0 {
		t.Fatalf("devices %+v, warnings %v", snap.Devices, snap.Warnings)
	}
	d := snap.Devices[1] // a name with two spaces in it
	if d.Name != "ap-hall  (1)" || d.MgmtIP != "10.0.0.32" || d.Model != "515" || d.Serial != "SYNTHAP002" || d.OSVersion != "8.13.0.0" || d.Kind != model.KindAP {
		t.Errorf("device %+v", d)
	}
	if len(snap.Configs) != 1 {
		t.Fatalf("configs %+v", snap.Configs)
	}
	c := snap.Configs[0]
	if c.Name != ConfigName || c.Masked != 4 || c.DeviceKey != "" || !strings.Contains(c.Content, " essid lab-wifi\n") {
		t.Errorf("config %+v", c)
	}
}

// Each access point's uplink and its neighbours: the router once per VLAN and once for the port.
func TestParsePorts(t *testing.T) {
	snap, err := Parse("aruba-ssh", readFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Interfaces) != 3 || len(snap.Neighbors) != 7 {
		t.Fatalf("%d interfaces, %d neighbours: %+v", len(snap.Interfaces), len(snap.Neighbors), snap.Neighbors)
	}
	for _, i := range snap.Interfaces {
		if i.Name != "eth0" || !i.OperUp || i.Kind != model.IfEthernet {
			t.Errorf("interface %+v", i)
		}
	}
	n := snap.Neighbors[2]
	if n.DeviceKey != "ap:SYNTHAP001" || n.LocalPort != "eth0" || n.ChassisID != "02:00:00:00:05:01" || n.PortID != "ether2" ||
		n.PortDesc != "bridge/ether2" || n.SysName != "router-1" || !slices.Equal(n.MgmtIPs, []string{"10.0.0.1"}) {
		t.Errorf("neighbour %+v", n)
	}
}

func TestParseLLDPOther(t *testing.T) {
	// A second port, no address, a port ID that is a MAC; and answers that hold no neighbour.
	ns := parseLLDP("Interface: eth1, Number of neighbors: 1\n\nChassis id: 02-00-00-00-06-01\n" +
		"Interface description: Port 3, uplink, ID: 02:00:00:00:06:03, MTU: 1500\nSystem name: sw-1\n")
	if len(ns) != 1 || ns[0].LocalPort != "eth1" || ns[0].ChassisID != "02:00:00:00:06:01" || ns[0].PortDesc != "Port 3, uplink" ||
		ns[0].PortID != "02:00:00:00:06:03" || len(ns[0].MgmtIPs) != 0 {
		t.Errorf("neighbours %+v", ns)
	}
	for _, s := range []string{"", "% Parse error\n", "Interface: eth0, Number of neighbors: 0\n"} {
		if ns := parseLLDP(s); len(ns) != 0 {
			t.Errorf("%q: %+v", s, ns)
		}
	}
	snap := collector.NewSnapshot("x", Kind)
	addPorts(snap, &ap{ip: "10.0.0.9", uplink: "mesh"}, "")
	if len(snap.Interfaces) != 0 {
		t.Errorf("a mesh uplink became a port: %+v", snap.Interfaces)
	}
}

// Read over SNMP as well, an access point stays one device, and what SNMP says about it wins.
func TestJoinsTheSNMPDevices(t *testing.T) {
	mine, err := Parse("aruba-ssh", readFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	other := collector.NewSnapshot("aruba", "snmp")
	for i, serial := range []string{"SYNTHAP001", "SYNTHAP002", ""} { // the third by its address
		ip := fmt.Sprintf("10.0.0.3%d", i+1)
		mac := fmt.Sprintf("02:00:00:00:31:0%d", i+1)
		other.Devices = append(other.Devices, model.Device{Key: "ap:" + mac, Kind: model.KindAP, Name: "from-snmp", Serial: serial,
			MgmtIP: ip, MACs: []string{mac}, OSVersion: "8.13.0.0_93127", Source: "snmp"})
		other.Addresses = append(other.Addresses, model.Address{DeviceKey: "ap:" + mac, IP: ip, Source: "snmp"})
	}
	res := correlate.Correlate([]*collector.Snapshot{mine, other})
	if len(res.Devices) != 3 {
		t.Fatalf("%d devices, want 3: %+v", len(res.Devices), res.Devices)
	}
	for _, d := range res.Devices {
		if len(d.Sources) != 2 || d.Name != "from-snmp" || d.OSVersion != "8.13.0.0_93127" {
			t.Errorf("device %+v", d)
		}
	}
	if len(res.Configs) != 1 || res.Configs[0].DeviceID != "" {
		t.Errorf("configs %+v", res.Configs)
	}
}

const secretConfig = `version 8.13.0.0-8.13.0
virtual-controller-key S3CRETvckey
name lab

snmp-server community S3CRETcommunity
snmp-server host 10.0.0.9 version 2c S3CRETtrap inform
snmp-server user rackward SHA S3CRETauth AES S3CRETpriv
hash-mgmt-min-password-length 8
hash-mgmt-password
hash-mgmt-user admin password hash S3CREThash
hash-mgmt-user view-only password hash S3CREThash2 usertype read-only
mgmt-user old S3CREThash3 guest-mgmt
user alice S3CRETalice radius
opendns me S3CRETdns
vpn ikepsk S3CRETike username vpnuser password S3CRETvpn
wlan ssid-profile "Lab Wi-Fi"
 essid "Lab Wi-Fi"
 opmode wpa2-psk-aes
 wpa-passphrase "S3CRET with spaces"
 wep-key S3CRETwep 1
 mpsk-local lab-keys
wlan mpsk-local lab-keys
 mpsk-local-passphrase tv S3CRETmpsk
wlan auth-server radius1
 ip 10.0.0.8
 key S3CRETradius
wlan ldap-server ldap1
 admin-password S3CRETldap
 key-attribute sAMAccountName
pppoe-uplink-profile
 pppoe-passwd S3CRETppp
 pppoe-chapsecret S3CRETchap
cellular-uplink-profile
 usb-passwd S3CRETusb
some-new-setting 0123456789abcdef0123456789abcdefS3CRET00
some-other 0123456789abcdef0123456789abcdef
-----BEGIN PRIVATE KEY-----
S3CRETpem
-----END PRIVATE KEY-----
airgroupservice airplay
 id urn:schemas-upnp-org:service:GroupRenderingControl:1
`

func TestMaskConfig(t *testing.T) {
	got, err := maskConfig(secretConfig, secretConfig)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "S3CRET") || strings.Contains(got, "0123456789abcdef") {
		t.Errorf("a secret is left:\n%s", got)
	}
	for _, want := range []string{"name lab\n", "hash-mgmt-min-password-length 8\n", "hash-mgmt-user admin [masked]\n",
		"hash-mgmt-user view-only [masked] usertype read-only\n", "user alice [masked] radius\n", " opmode wpa2-psk-aes\n",
		" essid \"Lab Wi-Fi\"\n", " mpsk-local lab-keys\n", " key-attribute sAMAccountName\n", "snmp-server user rackward [masked]\n",
		"snmp-server host 10.0.0.9 version 2c [masked]\n", " id urn:schemas-upnp-org:service:GroupRenderingControl:1\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing from:\n%s", want, got)
		}
	}
}

func TestMaskConfigTwoReads(t *testing.T) {
	configs.SetMaskKey([]byte("test"))
	defer configs.SetMaskKey(nil)
	const a = "version 8.13.0.0-8.13.0\nwlan ssid-profile x\n essid x\n wpa-passphrase aaaa\n"
	same, err := maskConfig(a, a)
	if err != nil || !strings.Contains(same, " wpa-passphrase [masked ") {
		t.Errorf("a stable secret has a fingerprint: %q %v", same, err)
	}
	// Encrypted anew for each read: the text must not change with it.
	x, err := maskConfig(a, strings.Replace(a, "aaaa", "bbbb", 1))
	y, err2 := maskConfig(strings.Replace(a, "aaaa", "cccc", 1), strings.Replace(a, "aaaa", "dddd", 1))
	if err != nil || err2 != nil || x != y || !strings.Contains(x, " wpa-passphrase [masked]\n") {
		t.Errorf("an unstable secret: %q %v, %q %v", x, err, y, err2)
	}
	for name, b := range map[string]string{"cut short": "version 8.13.0.0-8.13.0\nwlan ssid-profile x\n", "changed": strings.Replace(a, "essid x", "essid y", 1)} {
		if got, err := maskConfig(a, b); err == nil {
			t.Errorf("%s: no error, got %q", name, got)
		}
	}
	if _, err := maskConfig("% Parse error\n", "% Parse error\n"); err == nil {
		t.Error("an error message was kept as a config")
	}
}

func TestConfigSections(t *testing.T) {
	a := "version 8\nwlan ssid-profile x\n vlan 10\narm\n scanning\n"
	b := strings.Replace(a, "vlan 10", "vlan 20", 1)
	if got := configs.Sections("indent", a, b, configs.Lines(a, b)); !slices.Equal(got, []string{"wlan ssid-profile x"}) {
		t.Errorf("sections %q", got)
	}
}

func TestParseLogs(t *testing.T) {
	c := &Collector{user: "view-only"}
	es, err := c.ParseLogs(readFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 3 {
		t.Fatalf("%d entries, want 3: %+v", len(es), es)
	}
	// Winter time: 17:20:16 is 16:20:16 UTC.
	if e := es[0]; !e.TS.Equal(time.Date(2026, 12, 28, 16, 20, 16, 0, time.UTC)) || e.App != "stm" || e.Severity != model.SevError ||
		e.Host != "ap-attic" || e.HostIP != "10.0.0.31" || !strings.HasPrefix(e.Message, "PAPI_Send failed") {
		t.Errorf("entry %+v", e)
	}
	// A failed login that no successful one follows is a real one.
	if e := es[1]; e.Action != "ssh_failed" || e.Actor != "admin" || e.Outcome != model.OutcomeFailure {
		t.Errorf("entry %+v", e)
	}
	// Summer time.
	if e := es[2]; !e.TS.Equal(time.Date(2026, 7, 4, 10, 0, 0, 0, time.UTC)) || e.Host != "ap-hall  (1)" {
		t.Errorf("entry %+v", e)
	}
	seen := map[string]bool{}
	for _, e := range es {
		if e.Key == "" || seen[e.Key] {
			t.Errorf("key %q", e.Key)
		}
		seen[e.Key] = true
	}
	// Another user's login stays, without the failed one that belongs to it.
	es, _ = (&Collector{user: "someone"}).ParseLogs(readFixture(t))
	if n := len(slices.DeleteFunc(es, func(e model.LogEntry) bool { return e.Actor != "view-only" })); n != 1 {
		t.Errorf("%d entries of the other user's login, want 1", n)
	}
}

func TestClock(t *testing.T) {
	const ams = "clock timezone Amsterdam 01 00\nclock summer-time CEST recurring last sunday march 02:00 last sunday october 03:00\n"
	const syd = "clock timezone Sydney 10 00\nclock summer-time AEDT recurring first sunday october 02:00 first sunday april 03:00\n"
	for _, x := range []struct{ clock, line, now, want string }{
		{ams, "Mar 29 01:59:59", "2026-12-28T00:00:00Z", "2026-03-29T00:59:59Z"},
		{ams, "Mar 29 03:00:00", "2026-12-28T00:00:00Z", "2026-03-29T01:00:00Z"},
		{ams, "Oct 25 03:00:00", "2026-12-28T00:00:00Z", "2026-10-25T02:00:00Z"},
		{ams, "Dec 31 23:59:00", "2027-01-02T00:00:00Z", "2026-12-31T22:59:00Z"}, // last year's
		{ams, "Jan  1 00:10:00", "2026-12-31T23:20:00Z", "2026-12-31T23:10:00Z"}, // the new year began there first
		{syd, "Jan 15 12:00:00", "2026-01-16T00:00:00Z", "2026-01-15T01:00:00Z"},
		{syd, "Jul 15 12:00:00", "2026-07-16T00:00:00Z", "2026-07-15T02:00:00Z"},
		{"clock timezone Newfoundland -03 30\n", "Jul 15 12:00:00", "2026-07-16T00:00:00Z", "2026-07-15T15:30:00Z"},
		{"", "Feb 29 12:00:00", "2028-03-01T00:00:00Z", "2028-02-29T12:00:00Z"},
	} {
		c, err := parseClock(x.clock)
		if err != nil {
			t.Fatal(err)
		}
		now, _ := time.Parse(time.RFC3339, x.now)
		if got, ok := c.time(x.line, now); !ok || got.Format(time.RFC3339) != x.want {
			t.Errorf("%q read at %s: %s, want %s", x.line, x.now, got.Format(time.RFC3339), x.want)
		}
	}
	if _, err := parseClock("clock summer-time X recurring sometime\n"); err == nil {
		t.Error("a rule that isn't understood gave no error")
	}
}

// --- a fake access point ---

type fakeAP struct {
	addr string
	key  ssh.PublicKey

	mu       sync.Mutex
	logins   int
	commands []string
}

func (f *fakeAP) seen() (int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logins, slices.Clone(f.commands)
}

// serve answers like Instant 8: a banner, a prompt with a space behind it, the echo of each command, CR LF.
func serve(t *testing.T, answers map[string]string) *fakeAP {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return serveOn(t, l, answers)
}

func serveOn(t *testing.T, l net.Listener, answers map[string]string) *fakeAP {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAP{key: signer.PublicKey()}
	cfg := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if m.User() != "view-only" || string(pw) != "a-password" {
			return nil, errors.New("no")
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	t.Cleanup(func() { _ = l.Close() })
	f.addr = l.Addr().String()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go f.session(conn, cfg, answers)
		}
	}()
	return f
}

func (f *fakeAP) session(conn net.Conn, cfg *ssh.ServerConfig, answers map[string]string) {
	defer func() { _ = conn.Close() }()
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.logins++
	f.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, reqs, err := nc.Accept()
		if err != nil {
			return
		}
		pty := false
		for r := range reqs {
			pty = pty || r.Type == "pty-req"
			_ = r.Reply(r.Type == "pty-req" || r.Type == "shell" && pty, nil)
			if r.Type == "shell" {
				break
			}
		}
		const prompt = "ap-attic# "
		_, _ = fmt.Fprintf(ch, "\r\nshow tech-support is useful # really\r\n\r\n%s", prompt)
		var line []byte
		b := make([]byte, 1)
		for {
			if _, err := ch.Read(b); err != nil {
				return
			}
			if b[0] != '\n' {
				line = append(line, b[0])
				continue
			}
			cmd := string(line)
			line = nil
			if cmd == "exit" {
				_ = ch.Close()
				return
			}
			f.mu.Lock()
			f.commands = append(f.commands, cmd)
			f.mu.Unlock()
			_, _ = fmt.Fprintf(ch, "%s\r\n%s\r\n", cmd, strings.ReplaceAll(answers[cmd], "\n", "\r\n"))
			time.Sleep(time.Millisecond) // the prompt comes on its own
			_, _ = fmt.Fprint(ch, " "+prompt)
		}
	}
}

func fakeCluster(t *testing.T) *fakeAP {
	raw := readFixture(t)
	aps := strings.Split(string(raw[FileAPs]), "\n")
	return serve(t, map[string]string{cmdAPs: strings.Join(aps[:6], "\n"), // the conductor alone: the others can't be faked on one address
		cmdConfig: secretConfig + "clock timezone Amsterdam 01 00\n", cmdLog: string(raw[LogFile("10.0.0.31")]),
		cmdLLDP: "eth0       02:00:00:00:05:01  B:R           bridge/ether2     110\n", cmdLLDP0: string(raw[LLDPFile("10.0.0.31")])})
}

func source(f *fakeAP) config.ArubaSSH {
	return config.ArubaSSH{Name: "aruba-ssh", Enabled: true, Target: f.addr, Username: "view-only", Password: "a-password", HostKey: keyText(f.key)}
}

func TestFetch(t *testing.T) {
	f := fakeCluster(t)
	c, err := New(source(f), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	raw, err := c.Fetch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for file, body := range raw {
		if strings.Contains(string(body), "S3CRET") {
			t.Errorf("%s holds a secret", file)
		}
	}
	snap, err := c.Parse(raw)
	if err != nil || len(snap.Devices) != 1 || len(snap.Configs) != 1 || len(snap.Warnings) != 0 || len(snap.Neighbors) != 3 {
		t.Fatalf("snapshot %+v %v", snap, err)
	}

	// The cycle's login already brought the log, and a second look a minute later logs in no more.
	for i, want := range []int{2, 0} {
		lr, err := c.FetchLogs(ctx, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		es, err := c.ParseLogs(lr)
		if err != nil || len(es) != want {
			t.Errorf("read %d: %d entries (%v), want %d", i+1, len(es), err, want)
		}
	}
	logins, sent := f.seen()
	if logins != 1 {
		t.Errorf("%d logins, want 1", logins)
	}
	if !slices.Equal(sent, []string{cmdAPs, cmdConfig, cmdConfig, cmdLLDP, cmdLLDP0, cmdLog}) {
		t.Errorf("sent %q", sent)
	}
	// Without a cycle for a while, the log is read by itself.
	c.now = func() time.Time { return time.Now().Add(time.Hour) }
	if _, err := c.FetchLogs(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if logins, _ := f.seen(); logins != 2 {
		t.Errorf("%d logins, want 2", logins)
	}
}

// Every access point is asked for its own log and neighbours, in one login each per cycle.
func TestFetchMembers(t *testing.T) {
	raw := readFixture(t)
	answers := func(ip string) map[string]string {
		return map[string]string{cmdAPs: strings.ReplaceAll(string(raw[FileAPs]), "10.0.0.3", "127.0.0."),
			cmdConfig: secretConfig + "clock timezone Amsterdam 01 00\n", cmdLog: string(raw[LogFile("10.0.0.32")]),
			cmdLLDP: "eth0       02:00:00:00:05:01  B:R           bridge/ether2     110\n", cmdLLDP0: string(raw[LLDPFile(ip)])}
	}
	first := serve(t, answers("10.0.0.31"))
	_, port, _ := net.SplitHostPort(first.addr)
	l, err := net.Listen("tcp", "127.0.0.2:"+port)
	if err != nil {
		t.Skip("this system has no 127.0.0.2: ", err)
	}
	second := serveOn(t, l, answers("10.0.0.32"))
	cfg := source(first) // the third access point's host key is missing
	cfg.HostKey += "," + keyText(second.key)
	if l, err = net.Listen("tcp", "127.0.0.3:"+port); err != nil {
		t.Skip("this system has no 127.0.0.3: ", err)
	}
	serveOn(t, l, answers("10.0.0.33"))
	c, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	snap, err := c.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Devices) != 3 || len(snap.Interfaces) != 3 || len(snap.Neighbors) != 5 || len(snap.Warnings) != 1 ||
		!strings.Contains(snap.Warnings[0], "of ap-office: ") || !strings.Contains(snap.Warnings[0], "isn't in Host key") {
		t.Errorf("%d devices, %d ports, %d neighbours, warnings %q", len(snap.Devices), len(snap.Interfaces), len(snap.Neighbors), snap.Warnings)
	}
	lr, err := c.FetchLogs(ctx, time.Time{})
	if err != nil || len(lr[LogFile("127.0.0.1")]) == 0 || len(lr[LogFile("127.0.0.2")]) == 0 || len(lr[FileMissing]) == 0 {
		t.Errorf("logs %v (%v)", lr.Files(), err)
	}
	for _, f := range []*fakeAP{first, second} {
		if n, _ := f.seen(); n != 1 {
			t.Errorf("%d logins, want 1", n)
		}
	}
}

// One access point that can't be read doesn't take the others' logs with it.
func TestMemberLogMissing(t *testing.T) {
	raw := readFixture(t)
	c := &Collector{name: "x", host: "10.0.0.31", port: "22", now: time.Now}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // no access point answers
	v := &visit{aps: string(raw[FileAPs]), logs: map[string]string{"10.0.0.31": "kept"}, lldp: map[string]string{}}
	c.visitMembers(ctx, v)
	note := strings.Join(v.unread, "\n")
	if v.logs["10.0.0.31"] != "kept" || len(v.logs) != 1 || !strings.Contains(note, "of ap-office: ") || !strings.Contains(note, "of ap-hall  (1): ") {
		t.Errorf("logs %q, note %q", v.logs, note)
	}
}

func TestHostKeyAndPassword(t *testing.T) {
	f := fakeCluster(t)
	other := fakeCluster(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for name, x := range map[string]struct {
		change  func(*config.ArubaSSH)
		wantErr string
	}{
		"no host key: says which one it was shown": {func(c *config.ArubaSSH) { c.HostKey = "" }, keyText(f.key)},
		"another host key":                         {func(c *config.ArubaSSH) { c.HostKey = keyText(other.key) }, "isn't in Host key"},
		"several, as ssh-keyscan writes them": {func(c *config.ArubaSSH) {
			c.HostKey = "10.0.0.32 " + keyText(other.key) + ",10.0.0.31 " + keyText(f.key)
		}, ""},
		"any host key":   {func(c *config.ArubaSSH) { c.HostKey, c.Insecure = "", true }, ""},
		"wrong password": {func(c *config.ArubaSSH) { c.Password = "wrong" }, "refused the username or password"},
	} {
		cfg := source(f)
		x.change(&cfg)
		c, err := New(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Fetch(ctx)
		if x.wantErr == "" && err != nil || x.wantErr != "" && (err == nil || !strings.Contains(err.Error(), x.wantErr)) {
			t.Errorf("%s: %v, want %q", name, err, x.wantErr)
		}
	}
	if _, err := New(config.ArubaSSH{Name: "x", Target: "10.0.0.31", HostKey: "ssh-ed25519 nonsense"}, nil); err == nil {
		t.Error("a broken host key was accepted")
	}
}

func TestOnlyKnownCommands(t *testing.T) {
	s := &session{}
	for _, cmd := range []string{"configure terminal", "reload", "show aps\nreload", ""} {
		if _, err := s.run(cmd); err == nil {
			t.Errorf("%q was not refused", cmd)
		}
	}
}
