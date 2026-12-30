package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMOTD(t *testing.T) {
	path := filepath.Join(t.TempDir(), "motd")
	var out strings.Builder
	if err := writeMOTD(&out, "shell", "xterm", path); err != nil || out.Len() != 0 {
		t.Fatalf("missing MOTD: %q, %v", out.String(), err)
	}

	for _, tc := range []struct{ request, term, content, want string }{
		{"shell", "xterm", "欢迎\n第二行\r\n第三行", "欢迎\r\n第二行\r\n第三行\r\n"},
		{"shell", "vt100", "Hello\n\n", "Hello\r\n\r\n"},
		{"shell", "xterm", "", ""},
		{"shell", "", "Hello", ""},
		{"exec", "xterm", "Hello", ""},
		{"exec", "", "Hello", ""},
		{"subsystem", "", "Hello", ""},
	} {
		if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := writeMOTD(&out, tc.request, tc.term, path); err != nil || out.String() != tc.want {
			t.Errorf("%+v: got %q, %v", tc, out.String(), err)
		}
	}
}
