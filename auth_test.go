package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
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

func TestSupplementaryGroups(t *testing.T) {
	a := account{name: "alice", gid: 2345}
	group := []byte(`# comment
primary:x:2345:alice
video:x:44:bob,alice
render:x:107:alice,bob
video2:x:44:alice
other:x:108:alice2
`)
	groups, err := a.supplementaryGroups(group)
	if err != nil || !slices.Equal(groups, []uint32{44, 107}) {
		t.Fatalf("groups=%v err=%v", groups, err)
	}
	for _, bad := range []string{"0", "4294967295", "4294967296", "-1", "", "44,45"} {
		if _, err := a.supplementaryGroups([]byte("bad:x:" + bad + ":alice\n")); err == nil {
			t.Errorf("accepted GID %q", bad)
		}
	}
	if groups, err := a.supplementaryGroups([]byte("video:x:44:bob\n")); err != nil || len(groups) != 0 {
		t.Fatalf("unexpected groups=%v err=%v", groups, err)
	}
}

func TestExecIdentity(t *testing.T) {
	a := account{name: "alice", uid: 1234, gid: 2345, home: "/home/alice"}
	command := []string{"/bin/bash", "-c", "echo 'one two' $USER"}
	req := a.execRequest(command, pty{})
	if req.User != a.uid || req.Group != a.gid || !slices.Equal(req.Command, command) {
		t.Fatalf("unexpected direct exec: %+v", req)
	}

	a.groups = []uint32{44, 107}
	req = a.execRequest(command, pty{})
	want := []string{"/usr/bin/setpriv", "--reuid", "+1234", "--regid", "+2345", "--groups", "+44,+107", "--"}
	if req.User != 0 || req.Group != a.gid || !slices.Equal(req.Command, append(want, command...)) {
		t.Fatalf("unexpected group setup: %+v", req)
	}
}
