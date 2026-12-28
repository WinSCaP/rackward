package aruba

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	dialTimeout    = 5 * time.Second
	sessionTimeout = 25 * time.Second
	maxOutput      = 4 << 20
)

// parseHostKeys reads public keys as ssh-keyscan or a known_hosts file writes
// them, one or more, separated by commas, spaces or lines.
func parseHostKeys(s string) ([]ssh.PublicKey, error) {
	f := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' })
	var out []ssh.PublicKey
	for i := 0; i+1 < len(f); i++ {
		if !strings.HasPrefix(f[i], "ssh-") && !strings.HasPrefix(f[i], "ecdsa-") {
			continue
		}
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(f[i] + " " + f[i+1]))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f[i], err)
		}
		out = append(out, k)
		i++
	}
	if len(out) == 0 && strings.TrimSpace(s) != "" {
		return nil, errors.New(`no key in it, expected "ssh-ed25519 AAAA…"`)
	}
	return out, nil
}

func keyText(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

// checkHostKey runs before the password is sent.
func (c *Collector) checkHostKey(host string, k ssh.PublicKey) error {
	if slices.ContainsFunc(c.hostKeys, func(x ssh.PublicKey) bool { return bytes.Equal(x.Marshal(), k.Marshal()) }) {
		return nil
	}
	if c.insecure {
		return nil
	}
	if len(c.hostKeys) == 0 {
		return fmt.Errorf("the host key isn't set, so the password was not sent. %s shows this key: %s (%s). If that is your access point, put it in Host key",
			host, keyText(k), ssh.FingerprintSHA256(k))
	}
	return fmt.Errorf("%s shows a host key that isn't in Host key, so the password was not sent: %s (%s). Add it only if you know why it is new (another access point, a replaced one)",
		host, keyText(k), ssh.FingerprintSHA256(k))
}

// keyAlgorithms asks for the kinds of key that are pinned: an access point can
// have several, and would otherwise show one that isn't. Nil: the defaults.
func keyAlgorithms(keys []ssh.PublicKey) []string {
	var out []string
	for _, k := range keys {
		algos := []string{k.Type()}
		if k.Type() == ssh.KeyAlgoRSA {
			algos = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
		}
		for _, a := range algos {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// session is a login shell on one access point. Instant's command line needs
// a terminal and ends every answer with its prompt.
type session struct {
	conn   net.Conn
	client *ssh.Client
	in     io.Writer
	out    io.Reader
	prompt string
	stop   func() bool
}

func (c *Collector) dial(ctx context.Context, host string) (*session, error) {
	addr := net.JoinHostPort(host, c.port)
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh: %w", err)
	}
	s := &session{conn: conn, stop: context.AfterFunc(ctx, func() { _ = conn.Close() })}
	deadline := time.Now().Add(sessionTimeout)
	if t, ok := ctx.Deadline(); ok && t.Before(deadline) {
		deadline = t
	}
	_ = conn.SetDeadline(deadline)
	if err := s.open(c, addr, host); err != nil {
		s.close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, fmt.Errorf("ssh %s: %w", host, err)
	}
	return s, nil
}

func (s *session) open(c *Collector, addr, host string) error {
	var keyErr error
	cc, chans, reqs, err := ssh.NewClientConn(s.conn, addr, &ssh.ClientConfig{
		User: c.user,
		Auth: []ssh.AuthMethod{ssh.Password(c.password),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = c.password
				}
				return answers, nil
			})},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			keyErr = c.checkHostKey(host, k)
			return keyErr
		},
		HostKeyAlgorithms: keyAlgorithms(c.hostKeys),
		Timeout:           dialTimeout,
	})
	switch {
	case keyErr != nil:
		return keyErr
	case err != nil && strings.Contains(err.Error(), "unable to authenticate"):
		return errors.New("the access point refused the username or password")
	case err != nil:
		return err
	}
	s.client = ssh.NewClient(cc, chans, reqs)
	sh, err := s.client.NewSession()
	if err != nil {
		return err
	}
	// Wide, so that no line is wrapped: `show aps` is over 500 characters.
	if err := sh.RequestPty("vt100", 1000, 2000, ssh.TerminalModes{}); err != nil {
		return err
	}
	if s.in, err = sh.StdinPipe(); err != nil {
		return err
	}
	if s.out, err = sh.StdoutPipe(); err != nil {
		return err
	}
	if err := sh.Shell(); err != nil {
		return err
	}
	_, err = s.read(func(text string) bool {
		m := promptLine.FindStringSubmatch(text)
		if m == nil {
			return false
		}
		s.prompt = m[1]
		return true
	})
	return err
}

func (s *session) close() {
	s.stop()
	if s.client != nil {
		if s.in != nil {
			_, _ = io.WriteString(s.in, "exit\n")
		}
		_ = s.client.Close()
	}
	_ = s.conn.Close()
}

var (
	// promptLine is the first prompt: "ap-1# ", after the login banner. An
	// access point that keeps a crash file puts a space in front of it.
	promptLine = regexp.MustCompile(`(?:^|\n) ?(\S[^\n]*[#>]) ?$`)
	escapes    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func clean(b []byte) string {
	return strings.ReplaceAll(escapes.ReplaceAllString(string(b), ""), "\r", "")
}

// read collects output until done says it is complete.
func (s *session) read(done func(text string) bool) (string, error) {
	var got []byte
	buf := make([]byte, 32<<10)
	for {
		n, err := s.out.Read(buf)
		got = append(got, buf[:n]...)
		if n > 0 {
			tail := got[max(0, len(got)-4096):]
			if done(clean(tail)) {
				return clean(got), nil
			}
		}
		switch {
		case errors.Is(err, io.EOF):
			return "", errors.New("the access point ended the session")
		case err != nil:
			return "", err
		case len(got) > maxOutput:
			return "", errors.New("the answer is too long")
		}
	}
}

// run sends one of commands and returns its output without echo and prompt.
func (s *session) run(cmd string) (string, error) {
	if !slices.Contains(commands, cmd) {
		return "", fmt.Errorf("refusing to send %q (read-only)", cmd)
	}
	if _, err := io.WriteString(s.in, cmd+"\n"); err != nil {
		return "", fmt.Errorf("%s: %w", cmd, err)
	}
	text, err := s.read(func(text string) bool {
		i := strings.LastIndexByte(text, '\n')
		return i >= 0 && strings.TrimSpace(text[i+1:]) == s.prompt
	})
	if err != nil {
		return "", fmt.Errorf("%s: no complete answer: %w", cmd, err)
	}
	text = text[:strings.LastIndexByte(text, '\n')+1]
	if first, rest, _ := strings.Cut(text, "\n"); strings.HasSuffix(strings.TrimSpace(first), cmd) {
		text = rest
	}
	return text, nil
}
