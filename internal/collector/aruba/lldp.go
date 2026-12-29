package aruba

import (
	"path"
	"regexp"
	"strings"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/model"
)

const dirLLDP = "show/lldp"

// LLDPFile is what one access point says it is plugged into.
func LLDPFile(ip string) string { return path.Join(dirLLDP, ip+".txt") }

var (
	// wiredPort is a port a cable goes into; a mesh access point's uplink is none.
	wiredPort = regexp.MustCompile(`^(eth|bond)\d+$`)

	lldpPort    = regexp.MustCompile(`^Interface: (\S+?),`)
	lldpChassis = regexp.MustCompile(`^Chassis id: (.*?)(?:, Management address: (\S+))?$`)
	lldpDesc    = regexp.MustCompile(`^Interface description: (.*), ID: (.*?)(?:, MTU: \d+)?$`)
)

// readLLDP asks an access point for the neighbours on its network ports. The
// short list says on which ports there are any; only the long one has a
// neighbour's name, address and port ID.
func (s *session) readLLDP() (string, error) {
	list, err := s.run(cmdLLDP)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	for _, d := range lldpDetails {
		if !regexp.MustCompile(`(?m)^` + d.port + `\s`).MatchString(list) {
			continue
		}
		text, err := s.run(d.cmd)
		if err != nil {
			return "", err
		}
		out.WriteString(text + "\n")
	}
	return out.String(), nil
}

// parseLLDP reads `show ap debug lldp neighbor interface … detail`, of one or more ports.
func parseLLDP(text string) []model.Neighbor {
	var out []model.Neighbor
	port := ""
	open := false // inside a neighbour's block
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if m := lldpPort.FindStringSubmatch(l); m != nil {
			port, open = m[1], false
			continue
		}
		if m := lldpChassis.FindStringSubmatch(l); m != nil && port != "" {
			n := model.Neighbor{LocalPort: port, Protocol: "lldp", ChassisID: macOr(m[1]), Source: Kind}
			if m[2] != "" {
				n.MgmtIPs = []string{m[2]}
			}
			out, open = append(out, n), true
			continue
		}
		if !open {
			continue
		}
		n := &out[len(out)-1]
		if m := lldpDesc.FindStringSubmatch(l); m != nil {
			n.PortDesc, n.PortID = m[1], macOr(m[2])
		} else if name, ok := strings.CutPrefix(l, "System name: "); ok {
			n.SysName = strings.TrimSpace(name)
		}
	}
	return out
}

func macOr(s string) string {
	if m := model.MustMAC(s); m != "" {
		return m
	}
	return s
}

// addPorts adds the network ports an access point is known to use: its uplink,
// and those with a neighbour. The commands say nothing about its other ports.
func addPorts(snap *collector.Snapshot, a *ap, lldp string) {
	seen := map[string]bool{}
	add := func(port string) {
		if seen[port] || !wiredPort.MatchString(port) {
			return
		}
		seen[port] = true
		snap.Interfaces = append(snap.Interfaces, model.Interface{DeviceKey: a.key(), Name: port, Kind: model.IfEthernet,
			OperUp: true, Source: Kind})
	}
	add(a.uplink)
	for _, n := range parseLLDP(lldp) {
		add(n.LocalPort)
		n.DeviceKey = a.key()
		snap.Neighbors = append(snap.Neighbors, n)
	}
}
