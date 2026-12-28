package aruba

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/configs"
	"github.com/Bestbow35/rackward/internal/model"
)

// ConfigName names the cluster's config.
const ConfigName = "Aruba Instant configuration"

var (
	// secretWord is a setting's name that is followed by a secret. Wider than
	// configs.IsSecret: a setting masked for nothing does less harm than a
	// passphrase kept.
	secretWord = regexp.MustCompile(`(?i)pass(word|wd|phrase|code)|^pass$|secret|psk$|(^|-)keys?($|-)|community|token|credential|(^|-)pin$`)
	// notSecret are the settings secretWord would catch that hold none.
	notSecret = []string{"hash-mgmt-min-password-length", "key-attribute", "leap-use-session-key"}
	// blob is a value that looks like a key, a hash or a certificate wherever it stands.
	blob = regexp.MustCompile(`^"?(?:[0-9A-Fa-f]{24,}|[A-Za-z0-9+/=]{32,})"?$`)
	// role is what may follow a user's password, and isn't secret.
	role = regexp.MustCompile(`\s(usertype \S+|read-only|guest-mgmt|portal|radius)$`)
	// SNMP trap receivers: the community or user follows the version.
	trapHost = regexp.MustCompile(`^(snmp-server host \S+ version \S+) (.+)$`)
)

// secretPart splits a line (without its indent) into what may be kept, the
// secret, and what may be kept after it. secret is "" when there is none.
func secretPart(line string) (before, secret, after string) {
	f := strings.Fields(line)
	if len(f) == 0 {
		return line, "", ""
	}
	// cut keeps n words and hides the rest.
	cut := func(n int) (string, string, string) {
		if len(f) <= n {
			return line, "", ""
		}
		return strings.Join(f[:n], " "), strings.Join(f[n:], " "), ""
	}
	user := 0 // the words before a user's password
	switch f[0] {
	case "hash-mgmt-user", "mgmt-user", "user", "opendns":
		user = 2
	case "snmp-server":
		if m := trapHost.FindStringSubmatch(strings.Join(f, " ")); m != nil {
			return m[1], m[2], ""
		}
		if len(f) > 1 && f[1] == "user" {
			return cut(3)
		}
	}
	if user > 0 {
		b, s, _ := cut(user)
		if m := role.FindStringIndex(s); m != nil {
			return b, s[:m[0]], s[m[0]:]
		}
		return b, s, ""
	}
	for i, w := range f {
		if (secretWord.MatchString(w) || configs.IsSecret(w)) && !slices.Contains(notSecret, strings.ToLower(w)) && i+1 < len(f) {
			return cut(i + 1)
		}
		if i > 0 && blob.MatchString(w) {
			return cut(i)
		}
	}
	if blob.MatchString(f[0]) {
		return "", line, ""
	}
	return line, "", ""
}

// maskConfig masks the secrets of `show running-config`, before anything else
// sees it, and leaves out the empty lines. It takes the output of two reads:
//   - where they differ in anything but a secret, one is incomplete or the
//     config was being changed: an error, so that no false change is kept;
//   - a secret that differs is one Instant encrypts anew for each read. It
//     gets no fingerprint, or every read would look like a changed secret.
func maskConfig(first, second string) (string, error) {
	a, b := configLines(first), configLines(second)
	if len(a) == 0 || !strings.HasPrefix(a[0], "version ") {
		return "", errors.New("the access point didn't answer with a configuration (is the account allowed to read it?)")
	}
	changed := errors.New("two reads in a row differ; it is read again next time")
	if len(a) != len(b) {
		return "", changed
	}
	var out strings.Builder
	section := ""
	pem := false
	for i, line := range a {
		text := strings.TrimLeft(line, " \t")
		indent := line[:len(line)-len(text)]
		if indent == "" {
			section = text
		}
		// A certificate or key written out in full: only its first and last line stay.
		if strings.HasPrefix(text, "-----") {
			pem = strings.HasPrefix(text, "-----BEGIN")
		} else if pem {
			continue
		}
		before, secret, after := secretPart(text)
		before2, secret2, after2 := secretPart(strings.TrimLeft(b[i], " \t"))
		if before != before2 || after != after2 || (secret == "") != (secret2 == "") {
			return "", changed
		}
		out.WriteString(indent + before)
		if secret != "" {
			masked := configs.MaskPrefix + "]"
			if secret == secret2 {
				field := before
				if indent != "" {
					field = section + "/" + before
				}
				masked = configs.Mask(field, secret)
			}
			if before != "" {
				out.WriteString(" ")
			}
			out.WriteString(masked + after)
		}
		out.WriteString("\n")
	}
	return out.String(), nil
}

func configLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimRight(l, " \t\r"); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// configVersion is the firmware from the config's first line, "version
// 8.13.0.0-8.13.0", written as the SNMP reader does.
func configVersion(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	v, ok := strings.CutPrefix(line, "version ")
	if !ok {
		return ""
	}
	v, _, _ = strings.Cut(v, "-")
	return v
}

// addConfig adds the configuration, if it was read. It is the whole cluster's
// and has no device: on the conductor's, its history would start again each
// time another access point takes that role.
func addConfig(snap *collector.Snapshot, text string) {
	if text == "" {
		return
	}
	snap.Configs = append(snap.Configs, model.ConfigFile{Source: snap.Collector, Name: ConfigName, Format: "indent", Ext: ".cfg",
		Content: text, Masked: strings.Count(text, configs.MaskPrefix)})
}
