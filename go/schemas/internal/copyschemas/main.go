// Command copyschemas refreshes go/schemas/v1 from the source of truth,
// schemas/v1 at the repo root (go:embed cannot reach outside the module).
// Run it with: go generate ./schemas (from the go directory).
package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: copyschemas <source dir> <dest dir>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "copyschemas:", err)
		os.Exit(1)
	}
}

func run(src, dst string) error {
	keep := map[string]bool{}
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		keep[rel] = true
		return os.WriteFile(out, b, 0o644)
	})
	if err != nil {
		return err
	}
	// Remove files that no longer exist in the source.
	return filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dst, p)
		if err != nil {
			return err
		}
		if !keep[rel] {
			return os.Remove(p)
		}
		return nil
	})
}
