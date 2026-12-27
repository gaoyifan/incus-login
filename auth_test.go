package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestAccount(t *testing.T) {
	const good = "alice:x:1200:1300:Alice:/srv/alice:/bin/bash\n"
	a, err := parseAccount("alice", []byte("root:x:0:0::/root:/bin/sh\n"+good))
	if err != nil || a.name != "alice" || a.uid != 1200 || a.gid != 1300 || a.home != "/srv/alice" || a.shell != "/bin/bash" {
		t.Fatalf("account: %+v, %v", a, err)
	}
	for _, bad := range []string{
		"", good + good, "not-" + good, "alice:x:1",
		strings.Replace(good, "1200", "0", 1),
		strings.Replace(good, "1300", "0", 1),
		strings.Replace(good, "1200", "4294967295", 1),
		strings.Replace(good, "/srv", "/srv/..", 1),
		strings.Replace(good, "/srv", "relative", 1),
		strings.Replace(good, "bash", "false", 1),
		strings.Replace(good, "bash", "nologin", 1),
	} {
		if _, err := parseAccount("alice", []byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestName(t *testing.T) {
	for _, bad := range []string{"", "root", "alice/bob", "../alice", "alice@host", "a:b", "-alice", "Alice", "a\n", strings.Repeat("a", 64)} {
		if _, err := lookup(nil, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestKeys(t *testing.T) {
	newKey := func() ssh.PublicKey {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	key := newKey()
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " alice@example.org\n"
	a := account{keys: []byte("# comment\ninvalid\n\t" + line)}
	if !a.permits(key) || a.permits(newKey()) || a.permits(&ssh.Certificate{Key: key}) {
		t.Fatal("expected only the exact, plain public key")
	}
	for _, prefix := range []string{"# ", "restrict ", "no-pty ", "cert-authority ", `command="echo test" `, `from="10.0.0.0/8" `} {
		a.keys = []byte(prefix + line)
		if a.permits(key) {
			t.Errorf("accepted %q", prefix)
		}
	}
}
