package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Every update copies the files to the other system, so they have limits.
const (
	largestBootFile = 256 << 20
	allBootFiles    = 1 << 30
)

func (s *Server) GetDhcpOptions(context.Context, api.GetDhcpOptionsRequestObject) (api.GetDhcpOptionsResponseObject, error) {
	return api.GetDhcpOptions200JSONResponse(model.KnownDhcpOptions()), nil
}

// bootFiles lists what the TFTP server has. Uploads that are still coming start with a dot.
func (s *Server) bootFiles() ([]api.BootFile, error) {
	out := []api.BootFile{}
	err := filepath.WalkDir(s.BootFiles, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".") {
			return err
		}
		i, err := d.Info()
		if err != nil {
			return nil // deleted meanwhile
		}
		name, err := filepath.Rel(s.BootFiles, path)
		out = append(out, api.BootFile{Name: filepath.ToSlash(name), Size: i.Size(), Changed: i.ModTime().UTC()})
		return err
	})
	return out, err
}

func (s *Server) GetBootFiles(context.Context, api.GetBootFilesRequestObject) (api.GetBootFilesResponseObject, error) {
	l, err := s.bootFiles()
	on := model.TftpInterfaces(s.engine.Effective())
	if on == nil {
		on = []string{}
	}
	return api.GetBootFiles200JSONResponse{Files: l, Interfaces: on}, err
}

func (s *Server) UploadBootFile(ctx context.Context, r api.UploadBootFileRequestObject) (api.UploadBootFileResponseObject, error) {
	name := r.Params.Name
	if !model.BootFileName(name) {
		return nil, fail(http.StatusUnprocessableEntity, "%q is not a name for a file. Use letters, digits, dots and dashes, such as boot/ipxe.efi", name)
	}
	from(ctx).detail = name
	s.uploads.Lock()
	defer s.uploads.Unlock()
	l, err := s.bootFiles()
	if err != nil {
		return nil, err
	}
	room := int64(allBootFiles)
	for _, f := range l {
		if f.Name != name {
			room -= f.Size
		}
	}
	// dnsmasq reads them as a user without rights.
	if err := os.MkdirAll(s.BootFiles, 0o755); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(s.BootFiles)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if dir := filepath.Dir(name); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return nil, fail(http.StatusConflict, "%q is a file already, so it cannot be a directory", dir)
		}
	}
	if i, err := root.Stat(name); err == nil && i.IsDir() {
		return nil, fail(http.StatusConflict, "%q is a directory already", name)
	}
	const part = ".upload"
	f, err := root.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Remove(part) }()
	n, err := io.Copy(f, io.LimitReader(r.Body, min(room, largestBootFile)+1))
	if err = errors.Join(err, f.Chmod(0o644), f.Close()); err != nil {
		if errors.Is(err, syscall.ENOSPC) {
			return nil, fail(http.StatusInsufficientStorage, "The drive is full")
		}
		return nil, err
	}
	switch {
	case n > largestBootFile:
		return nil, fail(http.StatusRequestEntityTooLarge, "A file can have up to 256 MB")
	case n > room:
		return nil, fail(http.StatusRequestEntityTooLarge, "All files together can have up to 1 GB. Delete some first")
	case n == 0:
		return nil, fail(http.StatusUnprocessableEntity, "The file is empty")
	}
	if err := root.Rename(part, name); err != nil {
		return nil, fmt.Errorf("storing %s: %w", name, err)
	}
	return api.UploadBootFile204Response{}, nil
}

func (s *Server) DeleteBootFile(ctx context.Context, r api.DeleteBootFileRequestObject) (api.DeleteBootFileResponseObject, error) {
	name := r.Params.Name
	from(ctx).detail = name
	s.uploads.Lock()
	defer s.uploads.Unlock()
	l, err := s.bootFiles()
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(l, func(f api.BootFile) bool { return f.Name == name }) {
		return nil, fail(http.StatusNotFound, "There is no file named %q", name)
	}
	root, err := os.OpenRoot(s.BootFiles)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := root.Remove(name); err != nil {
		return nil, err
	}
	for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
		if root.Remove(dir) != nil {
			break // something else is in it
		}
	}
	return api.DeleteBootFile204Response{}, nil
}
