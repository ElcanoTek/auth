package auth

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// embedded lists the files the binary carries, by repository path.
func embedded(t *testing.T) []string {
	t.Helper()
	var names []string
	if err := fs.WalkDir(boxFiles, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			names = append(names, p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return names
}

// A box has no checkout, so a file added to deploy/ or scripts/lib/ reaches it
// only through the embed list.
func TestEveryBoxFileIsEmbedded(t *testing.T) {
	want := []string{
		".env.local.example", "scripts/bootstrap.sh", "scripts/cosign.lock",
		"scripts/doctor.sh", "scripts/update.sh", "scripts/version.sh",
	}
	for _, dir := range []string{"deploy", "scripts/lib"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			want = append(want, dir+"/"+e.Name())
		}
	}
	got := embedded(t)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("the binary carries %v\nthe repository has %v", got, want)
	}
}

func TestExtractBoxFiles(t *testing.T) {
	absent := filepath.Join(t.TempDir(), "out")
	for _, dir := range []string{absent, t.TempDir()} { // absent, and empty
		if err := ExtractBoxFiles(dir); err != nil {
			t.Fatal(err)
		}
		count := 0
		if err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				count++
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		names := embedded(t)
		if count != len(names) {
			t.Errorf("%d files written, want %d", count, len(names))
		}
		for _, name := range names {
			want, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, boxPath(name))
			got, err := os.ReadFile(out)
			if err != nil || string(got) != string(want) {
				t.Errorf("%s: %v, or not the same bytes", name, err)
				continue
			}
			fi, err := os.Lstat(out)
			if err != nil || fi.Mode() != boxMode(name) {
				t.Errorf("%s: mode %v (%v), want %v", name, fi.Mode(), err, boxMode(name))
			}
		}
	}
	// The paths the wrapper, the scripts and the old layout's hand-over use.
	for path, mode := range map[string]fs.FileMode{
		"update.sh": 0o755, "doctor.sh": 0o755, "bootstrap.sh": 0o755, "version.sh": 0o755,
		"cosign.lock": 0o644, "lib/release.sh": 0o644, "lib/layout.sh": 0o644, "lib/envfile.sh": 0o644,
		"deploy/auth-cli": 0o755, "deploy/auth-server.service": 0o644, "deploy/auth.target": 0o644,
		"deploy/Caddyfile": 0o644, "deploy/motd": 0o644, "env.local.example": 0o644,
	} {
		fi, err := os.Lstat(filepath.Join(absent, path))
		if err != nil {
			t.Error(err)
		} else if fi.Mode() != mode {
			t.Errorf("%s: mode %v, want %v", path, fi.Mode(), mode)
		}
	}
}

func TestExtractBoxFilesRefuses(t *testing.T) {
	root := t.TempDir()
	mkdir := func(name string) string {
		p := filepath.Join(root, name)
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	symlink := func(target, link string) string {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		return link
	}
	target := mkdir("target")
	link := symlink(target, filepath.Join(root, "link"))
	dangling := symlink(filepath.Join(root, "nowhere"), filepath.Join(root, "dangling"))
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	planted := mkdir("planted")
	symlink(file, filepath.Join(planted, "update.sh"))

	for _, dir := range []string{
		"", link, link + "/", dangling, file, planted,
		filepath.Join(root, "no", "parent"),
		strings.Join([]string{root, "planted", "..", "escape"}, "/"),
	} {
		if err := ExtractBoxFiles(dir); err == nil {
			t.Errorf("ExtractBoxFiles(%q) must be refused", dir)
		}
	}
	if left, _ := os.ReadDir(target); len(left) != 0 {
		t.Errorf("wrote through a link: %v", left)
	}
	if fi, err := os.Stat(file); err != nil || fi.Size() != 0 {
		t.Error("wrote through a planted link")
	}
	for _, name := range []string{"nowhere", "escape"} {
		if _, err := os.Lstat(filepath.Join(root, name)); err == nil {
			t.Errorf("%s was created", name)
		}
	}
}
