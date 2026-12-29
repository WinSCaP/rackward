package aruba

import (
	"regexp"
	"slices"
	"strings"
)

// ap is one row of `show aps`.
type ap struct {
	name, ip, model, serial string
	uplink                  string // "eth0"
	conductor               bool
}

func (a *ap) key() string {
	if a.serial != "" {
		return "ap:" + a.serial
	}
	return "ap:" + a.ip
}

var (
	// A name can have spaces, even two together, so a row is found by the address after it.
	apRow   = regexp.MustCompile(`^\s*(.+?)\s{2,}(\d+\.\d+\.\d+\.\d+)(\*?)\s+(.*)$`)
	columns = regexp.MustCompile(`\s{2,}`)
)

// parseAPs reads the table of `show aps`. The conductor's address ends in *.
func parseAPs(out string) []ap {
	var head []string // the columns after "IP Address"
	var list []ap
	for _, l := range strings.Split(out, "\n") {
		if head == nil {
			if cells := columns.Split(strings.TrimSpace(l), -1); len(cells) > 2 && cells[0] == "Name" && cells[1] == "IP Address" {
				head = cells[2:]
			}
			continue
		}
		m := apRow.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		cells := columns.Split(strings.TrimSpace(m[4]), -1)
		cell := func(col string) string {
			i := slices.Index(head, col)
			if i < 0 || i >= len(cells) || strings.Trim(cells[i], "-") == "" {
				return ""
			}
			return cells[i]
		}
		typ, _, _ := strings.Cut(cell("Type"), "(") // "515(indoor)"
		list = append(list, ap{name: m[1], ip: m[2], conductor: m[3] == "*", model: typ, serial: cell("Serial #"),
			uplink: cell("Uplink Port")})
	}
	return list
}
