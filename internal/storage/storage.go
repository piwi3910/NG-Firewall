// Package storage is what kvguardd and kvguard-storage have in common. The second
// connects the disks that are on a NAS. kvguardd never touches them itself: a NAS that
// does not answer blocks whoever asks it for a file, for as long as it likes.
package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	// Dir is where everything is mounted. It is not in the directory of the volumes, so
	// nothing that walks through those ends up on a NAS.
	Dir = "/var/lib/kvguard-storage"
	// StateDir has which volumes on a NAS are ours, and the name that it knows this firewall
	// by. It is next to the configuration, because an update starts another system that
	// needs them too.
	StateDir = "/var/lib/kvguard/storage"
	// Socket is where kvguard-storage tells how the disks are.
	Socket = "/run/kvguard-storage/control.sock"
	// Program is kvguard-storage.
	Program = "/usr/lib/kvguard/kvguard-storage"
	// Driver is the CSI driver for TrueNAS. It comes with the package of Kubernetes, but
	// needs nothing of it.
	Driver = "/usr/lib/kvguard/platform/truenas-csi"
)

// Settings are all profiles and the disks on them.
type Settings struct {
	Profiles []Profile `json:"profiles"`
}

// Profile is a storage profile, with its disks.
type Profile struct {
	ID       string             `json:"id"` // does not change with the name
	Settings api.StorageProfile `json:"settings"`
	Disks    []Disk             `json:"disks"`
}

// Disk is a directory of a container, or a disk of a virtual machine.
type Disk struct {
	ID       string `json:"id"`
	Workload string `json:"workload"`
	Path     string `json:"path"`
	// Part is the companion that has it, if it is not the container itself.
	Part string `json:"part,omitempty"`
	// Folder exists on the share already. What is in it is not ours.
	Folder  string `json:"folder,omitempty"`
	SizeGb  int    `json:"sizeGb,omitempty"`
	Machine bool   `json:"machine,omitempty"`
	// Off is set while what uses it is switched off.
	Off bool `json:"off,omitempty"`
}

// State is how a profile is.
type State struct {
	ID        string          `json:"id"`
	State     api.ModuleState `json:"state"`
	Message   string          `json:"message,omitempty"`
	Size      int64           `json:"size,omitempty"`
	Free      int64           `json:"free,omitempty"`
	Initiator string          `json:"initiator,omitempty"`
	Disks     []DiskState     `json:"disks"`
}

// DiskState is how a disk is. Those that nothing uses any more are there too.
type DiskState struct {
	ID       string `json:"id"`
	Workload string `json:"workload"`
	Path     string `json:"path"`
	Machine  bool   `json:"machine,omitempty"`
	Place    string `json:"place,omitempty"`
	Ready    bool   `json:"ready,omitempty"`
	Message  string `json:"message,omitempty"`
	// Generation is another one each time it is mounted. What runs still has the mount
	// of before, which does not come back, so it has to start again.
	Generation int64 `json:"generation,omitempty"`
}

// DiskDir is where a disk is on the firewall.
func DiskDir(profile, id string) string { return filepath.Join(Dir, "disks", profile, id) }

// Client asks kvguard-storage.
type Client struct{ http *http.Client }

// NewClient finds it at socket.
func NewClient(socket string) *Client {
	return &Client{&http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}}}
}

func (c *Client) do(ctx context.Context, method, path string, out any) error {
	r, err := http.NewRequestWithContext(ctx, method, "http://storage"+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(r)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return fmt.Errorf("the service for storage profiles does not answer: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return errors.New(string(b))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// States tells how all profiles are. It answers from memory, also while a NAS hangs.
func (c *Client) States(ctx context.Context) ([]State, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var out []State
	return out, c.do(ctx, http.MethodGet, "/", &out)
}

// Delete deletes a disk that nothing uses, with its data.
func (c *Client) Delete(ctx context.Context, profile, disk string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return c.do(ctx, http.MethodDelete, "/"+url.PathEscape(profile)+"/"+url.PathEscape(disk), nil)
}

// Verdict is the result of a test.
type Verdict struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}
