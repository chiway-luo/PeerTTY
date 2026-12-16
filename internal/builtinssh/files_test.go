package builtinssh

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTransferNames(t *testing.T) {
	for _, leaf := range []string{"", ".", "..", "../x", "/etc", "x/y", "x\\y", "C:stream", ".. ", "bad\x00name"} {
		if validLeaf(leaf) {
			t.Errorf("accepted unsafe leaf %q", leaf)
		}
	}
	if !validLeaf("中文 1.txt") {
		t.Fatal("valid name rejected")
	}
	for input, want := range map[string]string{":C:\\Users\\Alex": "/C:/Users/Alex", "remote:~/file": "file", ":/tmp/log": "/tmp/log", ":": "."} {
		if got, remote := splitPath(input); got != want || !remote {
			t.Errorf("%q: got %q, %t", input, got, remote)
		}
	}
	if _, remote := splitPath("C:\\tmp"); remote {
		t.Fatal("mistook local drive for remote prefix")
	}
	fields, err := fileWords("put \"C:\\user dir\\a b\" '中文 1.txt'")
	if err != nil || !slices.Equal(fields, []string{"put", "C:\\user dir\\a b", "中文 1.txt"}) {
		t.Fatalf("%q: %v", fields, err)
	}
	if _, err = fileWords("get 'bad"); err == nil {
		t.Fatal("unclosed quote")
	}
}

type interrupted struct{}

func (interrupted) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestFailedDownloadPreservesExistingFile(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "saved")
	if err := os.WriteFile(dest, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	dst := side{}
	if err := dst.writeFile(dest, io.MultiReader(strings.NewReader("part"), interrupted{}), 9, 0600); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	if err := dst.writeFile(dest, strings.NewReader("short"), 10, 0600); err == nil {
		t.Fatal("accepted short copy")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatal("temporary file left behind", err)
	}
	data, err := os.ReadFile(dest)
	if err != nil || string(data) != "old" {
		t.Fatalf("lost previous contents: %q %v", data, err)
	}
	if err := dst.writeFile(dest, strings.NewReader("new"), 3, 0600); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(dest)
	if err != nil || string(data) != "new" {
		t.Fatal("did not commit new file")
	}
}
