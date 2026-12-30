// Command database runs the database of the DNS filter in its container, which
// has no shell. It starts from a ready-made copy, because everything in the
// database is made from the configuration of the firewall again:
//
//	database TEMPLATE DIRECTORY SOCKET-DIRECTORY
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// options keep it small and spare the disk. Nothing connects from outside, and
// what the last second before a power cut brought may be lost.
var options = []string{
	"listen_addresses=", "unix_socket_permissions=0700", "max_connections=40", "shared_buffers=16MB", "jit=off",
	"wal_level=minimal", "max_wal_senders=0", "synchronous_commit=off", "min_wal_size=32MB", "max_wal_size=128MB",
	"max_parallel_workers=0", "timezone=UTC", "log_timezone=UTC",
}

// prepare makes dir a copy of template, unless it already is a database of the
// same version of PostgreSQL.
func prepare(template, dir string) error {
	want, err := os.ReadFile(filepath.Join(template, "PG_VERSION"))
	if err != nil {
		return err
	}
	if have, err := os.ReadFile(filepath.Join(dir, "PG_VERSION")); err == nil && bytes.Equal(have, want) {
		return nil
	}
	// The copy gets its name when it is complete.
	next := dir + ".new"
	if err := errors.Join(os.RemoveAll(next), os.CopyFS(next, os.DirFS(template))); err != nil {
		return err
	}
	return errors.Join(os.Chmod(next, 0o700), os.RemoveAll(dir), os.Rename(next, dir))
}

func run(template, dir, sockets string) error {
	syscall.Umask(0o077)
	if err := prepare(template, dir); err != nil {
		return err
	}
	if err := os.MkdirAll(sockets, 0o700); err != nil {
		return err
	}
	version, err := os.ReadFile(filepath.Join(dir, "PG_VERSION"))
	if err != nil {
		return err
	}
	program := fmt.Sprintf("/usr/lib/postgresql/%s/bin/postgres", bytes.TrimSpace(version))
	args := []string{program, "-D", dir, "-c", "unix_socket_directories=" + sockets}
	for _, o := range options {
		args = append(args, "-c", o)
	}
	return syscall.Exec(program, args, os.Environ())
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "use: database TEMPLATE DIRECTORY SOCKET-DIRECTORY")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintln(os.Stderr, "the database cannot start:", err)
		os.Exit(1)
	}
}
