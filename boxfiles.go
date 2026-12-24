// Package auth carries the operator files of a production box inside the
// auth-admin binary, so a box needs no source checkout: the scripts, units and
// templates a signed release installs are the ones built and signed with it.
// It sits at the module root because go:embed cannot reach above its package,
// and the files come from both deploy/ and scripts/.
package auth

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// boxFiles is every file a box needs, at its path in this repository.
// boxfiles_test.go fails when one is added to deploy/ or scripts/lib/ and not
// listed here.
//
//go:embed deploy/auth-cli deploy/auth-server.service deploy/auth.target deploy/Caddyfile deploy/motd
//go:embed scripts/bootstrap.sh scripts/doctor.sh scripts/update.sh scripts/version.sh scripts/cosign.lock
//go:embed scripts/lib/*.sh
//go:embed .env.local.example
var boxFiles embed.FS

// boxPath is where a repository file goes below /usr/local/lib/auth: scripts/
// is the top level there, deploy/ keeps its name.
func boxPath(name string) string {
	if name == ".env.local.example" {
		return "env.local.example"
	}
	return strings.TrimPrefix(name, "scripts/")
}

// boxMode is 0755 for what is run and 0644 for what is read (lib/ is sourced,
// never run).
func boxMode(name string) fs.FileMode {
	if name == "deploy/auth-cli" || (path.Dir(name) == "scripts" && path.Ext(name) == ".sh") {
		return 0o755
	}
	return 0o644
}

// ExtractBoxFiles writes the operator files into dir exactly as they are laid
// out under /usr/local/lib/auth. dir must be an empty directory, or absent
// below a directory that exists. No symbolic link is followed: dir must not be
// one or contain "..", nothing is written outside it, and no existing file is
// replaced.
func ExtractBoxFiles(dir string) error {
	if dir == "" || slices.Contains(strings.Split(filepath.ToSlash(dir), "/"), "..") {
		return fmt.Errorf("%q is not an acceptable directory (empty, or contains ..)", dir)
	}
	// Without a trailing slash: "link/" would name the link's target.
	dir = filepath.Clean(dir)
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) { //nolint:gosec // public files
		return err
	}
	want, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !want.IsDir() {
		return fmt.Errorf("%s is not a directory (a symbolic link is refused)", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	// What was opened is what was checked, not a link swapped in between.
	if got, err := root.Stat("."); err != nil {
		return err
	} else if !os.SameFile(want, got) {
		return fmt.Errorf("%s changed while it was opened", dir)
	}
	if have, err := fs.ReadDir(root.FS(), "."); err != nil {
		return err
	} else if len(have) > 0 {
		return fmt.Errorf("%s is not empty", dir)
	}
	for _, sub := range []string{"deploy", "lib"} {
		if err := root.Mkdir(sub, 0o755); err != nil {
			return err
		}
		if err := root.Chmod(sub, 0o755); err != nil { // whatever the umask
			return err
		}
	}
	return fs.WalkDir(boxFiles, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		return extractBoxFile(root, name)
	})
}

func extractBoxFile(root *os.Root, name string) (err error) {
	b, err := boxFiles.ReadFile(name)
	if err != nil {
		return err
	}
	// O_EXCL: never through a link, never over a file.
	f, err := root.OpenFile(boxPath(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, boxMode(name))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write(b); err != nil {
		return err
	}
	return f.Chmod(boxMode(name))
}
