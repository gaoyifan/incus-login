package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	incus "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

var validName = regexp.MustCompile("^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")
var denied = errors.New("access denied")

type account struct {
	name, home, shell, uuid string
	uid, gid                uint32
	groups                  []uint32
	keys                    []byte
}

func ownerOK(info os.FileInfo, uid uint32) bool {
	st, ok := info.Sys().(*sftp.FileStat)
	return ok && (st.UID == 0 || st.UID == uid) && info.Mode().Perm()&0022 == 0
}

func checkPath(fs *sftp.Client, file string, uid uint32) error {
	for p := file; ; p = path.Dir(p) {
		fi, err := fs.Lstat(p)
		if err != nil || !ownerOK(fi, uid) {
			return denied
		}
		if (p == file && !fi.Mode().IsRegular()) || (p != file && !fi.IsDir()) {
			return denied
		}
		if p == "/" {
			break
		}
	}
	return nil
}

// This is the Incus file API, never the SSH client's SFTP subsystem.
func readFile(fs *sftp.Client, file string, uid uint32) ([]byte, error) {
	const limit = 1 << 20
	if err := checkPath(fs, file, uid); err != nil {
		return nil, err
	}
	f, err := fs.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !ownerOK(fi, uid) || fi.Size() > limit {
		return nil, denied
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return nil, denied
	}
	return b, nil
}

func parseAccount(name string, passwd []byte) (*account, error) {
	var a *account
	for line := range strings.SplitSeq(string(passwd), "\n") {
		if !strings.HasPrefix(line, name+":") {
			continue
		}
		f := strings.Split(line, ":")
		if a != nil || len(f) != 7 || !path.IsAbs(f[5]) || path.Clean(f[5]) != f[5] || !path.IsAbs(f[6]) {
			return nil, denied
		}
		uid, e1 := strconv.ParseUint(f[2], 10, 32)
		gid, e2 := strconv.ParseUint(f[3], 10, 32)
		if e1 != nil || e2 != nil || uid == 0 || gid == 0 || uid == 0xffffffff || gid == 0xffffffff {
			return nil, denied
		}
		if path.Clean(f[6]) != f[6] || path.Base(f[6]) == "nologin" || path.Base(f[6]) == "false" {
			return nil, denied
		}
		a = &account{name: name, home: f[5], shell: f[6], uid: uint32(uid), gid: uint32(gid)}
	}
	if a == nil {
		return nil, denied
	}
	return a, nil
}

// Keep group membership tied to the authenticated name, even for shared UIDs.
func (a *account) supplementaryGroups(group []byte) ([]uint32, error) {
	seen := map[uint32]bool{a.gid: true}
	var ids []uint32
	for line := range strings.SplitSeq(string(group), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.SplitN(line, ":", 4)
		if len(f) != 4 || !slices.Contains(strings.Split(f[3], ","), a.name) {
			continue
		}
		gid, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil || gid == 0 || gid == 0xffffffff {
			return nil, denied
		}
		if !seen[uint32(gid)] {
			seen[uint32(gid)] = true
			ids = append(ids, uint32(gid))
		}
	}
	return ids, nil
}

func containerID(d incus.InstanceServer, name string) string {
	box, _, err := d.GetInstance(name)
	if err != nil || box.Name != name || box.Type != "container" || box.StatusCode != api.Running {
		return ""
	}
	return box.Config["volatile.uuid"]
}

func lookup(d incus.InstanceServer, name string) (*account, error) {
	if name == "root" || !validName.MatchString(name) {
		return nil, denied
	}
	uuid := containerID(d, name)
	if uuid == "" {
		return nil, denied
	}
	fs, err := d.GetInstanceFileSFTP(name)
	if err != nil {
		return nil, err
	}
	defer fs.Close()
	passwd, err := readFile(fs, "/etc/passwd", 0)
	if err != nil {
		return nil, err
	}
	a, err := parseAccount(name, passwd)
	if err != nil {
		return nil, err
	}
	group, err := readFile(fs, "/etc/group", 0)
	if err != nil {
		return nil, err
	}
	a.groups, err = a.supplementaryGroups(group)
	if err != nil {
		return nil, err
	}
	if len(a.groups) > 0 {
		if err := checkPath(fs, setpriv, 0); err != nil {
			return nil, err
		}
	}
	a.uuid = uuid
	a.keys, err = readFile(fs, path.Join(a.home, ".ssh", "authorized_keys"), a.uid)
	if err != nil {
		return nil, err
	}
	return a, nil
}

// Skip restricted lines rather than accidentally turning them into unrestricted keys.
func (a *account) permits(key ssh.PublicKey) bool {
	if _, cert := key.(*ssh.Certificate); cert {
		return false
	}
	want := key.Marshal()
	for line := range bytes.SplitSeq(a.keys, []byte{'\n'}) {
		candidate, _, opts, _, err := ssh.ParseAuthorizedKey(line)
		if err == nil && len(opts) == 0 && bytes.Equal(candidate.Marshal(), want) {
			return true
		}
	}
	return false
}
