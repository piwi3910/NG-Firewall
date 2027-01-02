package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

// node is the name that the driver has for this machine.
const node = "kuvryn-guard"

// calls is how long one call of the driver may take.
const calls = 90 * time.Second

// csiDriver runs the CSI driver for TrueNAS, which speaks the same with us as with Kubernetes.
// It runs only while a profile needs it.

type csiDriver struct {
	program, run string

	mu       sync.Mutex
	backends map[string]map[string]any // by profile
	config   string                    // that it runs with
	parts    []*exec.Cmd
	conns    []*grpc.ClientConn
}

func newCSI(program, run string) *csiDriver { return &csiDriver{program: program, run: run} }

func (c *csiDriver) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.end()
}

func (c *csiDriver) end() {
	for _, x := range c.conns {
		_ = x.Close()
	}
	for _, p := range c.parts {
		_ = p.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { _ = p.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = p.Process.Kill()
		}
	}
	c.parts, c.conns, c.config = nil, nil, ""
}

// drop forgets a profile, and ends the driver with the last one.
func (c *csiDriver) drop(profile string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.backends[profile]; !ok {
		return
	}
	delete(c.backends, profile)
	if len(c.backends) == 0 {
		c.end()
	}
}

// endpoint is the address of the API of TrueNAS. Without encryption it would revoke the
// key at once.
func endpoint(p api.StorageProfile) string { return "wss://" + model.Str(p.Server) + "/api/current" }

func backend(p api.StorageProfile) map[string]any {
	b := map[string]any{"endpoint": endpoint(p), "username": model.Str(p.Username), "apiKey": model.Str(p.ApiKey), "pool": model.Str(p.Pool), "parentDataset": model.Str(p.Dataset)}
	if p.ServerTls != nil && *p.ServerTls == api.StorageProfileServerTlsNoVerify {
		b["insecureSkipVerify"] = true
	} else if s := model.Str(p.Certificate); s != "" {
		l := []int{} // how YAML has bytes
		for _, x := range []byte(s) {
			l = append(l, int(x))
		}
		b["caCert"] = l
	}
	return b
}

// clients starts the driver with the settings of a profile, and connects to it.
func (c *csiDriver) clients(profile string, p api.StorageProfile) (csi.ControllerClient, csi.NodeClient, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.backends == nil {
		c.backends = map[string]map[string]any{}
	}
	c.backends[profile] = backend(p)
	alive := len(c.parts) == 2
	for _, x := range c.parts {
		alive = alive && syscall.Kill(x.Process.Pid, 0) == nil && !ended(x.Process.Pid)
	}
	b, _ := json.Marshal(c.backends)
	if !alive || string(b) != c.config {
		c.end()
		if err := c.start(); err != nil {
			c.end()
			return nil, nil, err
		}
		c.config = string(b)
	}
	return csi.NewControllerClient(c.conns[0]), csi.NewNodeClient(c.conns[1]), nil
}

// ended reports whether a child has ended, and only waits to be looked at.
func ended(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return true
	}
	_, rest, _ := strings.Cut(string(b), ") ")
	return strings.HasPrefix(rest, "Z")
}

func (c *csiDriver) start() error {
	if _, err := os.Stat(c.program); err != nil {
		return errors.New("the package kvguard-platform is not installed")
	}
	for _, mode := range []string{"controller", "node"} {
		config, socket := filepath.Join(c.run, "truenas-"+mode+".json"), filepath.Join(c.run, "truenas-"+mode+".sock")
		// It has numbers about itself on a web server, for which there is no off. Nobody
		// else knows the port.
		b, err := json.Marshal(map[string]any{"backends": c.backends, "nodeID": node, "logLevel": "warn", "metricsAddr": "127.0.0.1:0"})
		if err != nil {
			return err
		}
		if err := writeFile(config, b, 0o600); err != nil {
			return err
		}
		_ = os.Remove(socket)
		cmd := exec.Command(c.program, "-mode", mode, "-endpoint", "unix://"+socket, "-config", config, "-node-id", node, "-host-root", "/")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
		if err := cmd.Start(); err != nil {
			return err
		}
		c.parts = append(c.parts, cmd)
		until := time.Now().Add(time.Minute)
		for {
			if x, err := net.Dial("unix", socket); err == nil {
				_ = x.Close()
				break
			}
			if ended(cmd.Process.Pid) || time.Now().After(until) {
				return errors.New("the driver for TrueNAS does not start. See the log of kvguard-storage")
			}
			time.Sleep(100 * time.Millisecond)
		}
		conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return err
		}
		c.conns = append(c.conns, conn)
	}
	return nil
}

// said is the error of the driver, without what gRPC adds.
func said(err error) error {
	if s, ok := status.FromError(err); ok && err != nil {
		return errors.New(s.Message())
	}
	return err
}

// volumes reads which volumes a profile has. TrueNAS itself does not know what for.
func (w *worker) volumes() (index, error) {
	l := index{}
	b, err := os.ReadFile(w.volumesFile())
	if errors.Is(err, fs.ErrNotExist) {
		return l, nil
	} else if err != nil {
		return nil, err
	}
	return l, json.Unmarshal(b, &l)
}

func (w *worker) volumesFile() string {
	return filepath.Join(w.d.state, "volumes", w.id+".json")
}

func (w *worker) keepVolumes(l index) error {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(w.volumesFile(), b, 0o600)
}

func capability(p api.StorageProfile) *csi.VolumeCapability {
	m := &csi.VolumeCapability_MountVolume{}
	switch protocol(p) {
	case api.StorageProfileProtocolIscsi, api.StorageProfileProtocolNvmeTcp:
		m.FsType = "ext4"
	case api.StorageProfileProtocolSmb:
		m.MountFlags = shareSMB
	default:
		// The driver would wait for a NAS that is away for ever.
		m.MountFlags = patienceNFS
	}
	return &csi.VolumeCapability{AccessType: &csi.VolumeCapability_Mount{Mount: m}, AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER}}
}

func protocol(p api.StorageProfile) api.StorageProfileProtocol {
	if p.Protocol == nil || *p.Protocol == "" {
		return api.StorageProfileProtocolNfs
	}
	return *p.Protocol
}

func (w *worker) trueNAS(p storage.Profile) (storage.State, error) {
	s := storage.State{State: api.ModuleStateRunning}
	all, err := w.volumes()
	if err != nil {
		return s, err
	}
	used := func(id string) bool {
		return slices.ContainsFunc(p.Disks, func(x storage.Disk) bool { return x.ID == id })
	}
	active := slices.ContainsFunc(p.Disks, func(x storage.Disk) bool { return !x.Off })
	for _, path := range w.d.notedOf(w.id) {
		id := filepath.Base(path)
		if !slices.ContainsFunc(p.Disks, func(x storage.Disk) bool { return x.ID == id && !x.Off }) {
			if err := w.withdraw(p.Settings, all, id); err != nil {
				slog.Warn("a disk on TrueNAS cannot be disconnected", "profile", p.Settings.Name, "error", err)
			}
		}
	}
	var first error
	for _, x := range p.Disks {
		d := stateOf(x, "")
		d.Path = title(x)
		if !x.Off {
			var err error
			if d.Generation, err = w.volume(p.Settings, all, x, used); err != nil {
				d.Message = sentence(said(err).Error())
				if first == nil {
					first = errors.New(d.Message)
				}
			}
			// What is mounted goes on while the API of TrueNAS is away.
			if m, ok := w.d.noted(w.diskDir(x.ID)); ok {
				if at, there := mountAt(w.diskDir(x.ID)); there && !at.broken() {
					d.Ready, d.Generation = true, m.Generation
				}
			}
		}
		d.Place = all[x.ID].Place
		s.Disks = append(s.Disks, d)
	}
	for id, e := range all {
		if !used(id) {
			s.Disks = append(s.Disks, storage.DiskState{ID: id, Workload: e.Workload, Path: e.Path, Machine: e.Machine, Place: e.Place})
		}
	}
	slices.SortStableFunc(s.Disks, func(a, b storage.DiskState) int {
		return strings.Compare(a.Workload+"\x00"+a.Path, b.Workload+"\x00"+b.Path)
	})
	if !active {
		w.d.csi.drop(w.id)
	}
	return s, first
}

// volume makes and mounts the volume of x, as far as that is not done.
func (w *worker) volume(p api.StorageProfile, all index, x storage.Disk, used func(string) bool) (int64, error) {
	at := w.diskDir(x.ID)
	gb64 := int64(x.SizeGb) * gb
	room := gb64
	if x.Machine {
		room += gb64/20 + gb // for the file system around the disk
	}
	id, known := all.find(x, w.id, used)
	e := all[id]
	point, there := mountAt(at)
	m, noted := w.d.noted(at)
	if there && noted && known && !point.broken() && e.SizeGb >= x.SizeGb {
		if e.Workload != x.Workload || e.Path != title(x) {
			e.Workload, e.Path = x.Workload, title(x)
			all[x.ID] = e
			return m.Generation, w.keepVolumes(all)
		}
		return m.Generation, nil
	}
	ctl, nd, err := w.d.csi.clients(w.id, p)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), calls)
	defer cancel()
	can := capability(p)
	params := map[string]string{"backend": w.id, "protocol": string(protocol(p))}
	secrets := map[string]string{}
	switch protocol(p) {
	case api.StorageProfileProtocolNvmeTcp:
		params["protocol"] = "nvme"
	case api.StorageProfileProtocolNfs:
		params["mode"], params["maproot"] = "0777", "root"
	case api.StorageProfileProtocolSmb:
		params["mode"], params["fileMode"], params["dirMode"] = "0777", "0777", "0777"
		secrets["username"], secrets["password"] = model.Str(p.SmbUsername), model.Str(p.SmbPassword)
		if d, u, ok := strings.Cut(secrets["username"], `\`); ok {
			secrets["username"], secrets["domain"] = u, d
		}
	}
	if !known {
		r, err := ctl.CreateVolume(ctx, &csi.CreateVolumeRequest{Name: "kg-" + strings.ReplaceAll(x.ID, "-", ""), Parameters: params,
			CapacityRange: &csi.CapacityRange{RequiredBytes: room}, VolumeCapabilities: []*csi.VolumeCapability{can}})
		if err != nil {
			return 0, err
		}
		e = entry{Place: r.Volume.VolumeId, Context: r.Volume.VolumeContext, SizeGb: x.SizeGb}
	} else if id != x.ID {
		delete(all, id)
	}
	e.Profile, e.Workload, e.Path, e.Machine = w.id, x.Workload, title(x), x.Machine
	all[x.ID] = e
	if err := w.keepVolumes(all); err != nil {
		return 0, err
	}
	grow := e.SizeGb < x.SizeGb
	if grow {
		if _, err := ctl.ControllerExpandVolume(ctx, &csi.ControllerExpandVolumeRequest{VolumeId: e.Place, CapacityRange: &csi.CapacityRange{RequiredBytes: room}, VolumeCapability: can}); err != nil {
			return 0, err
		}
	}
	staging := filepath.Join(w.d.dir, "staging", x.ID)
	if there && noted && point.broken() {
		if err := w.withdraw(p, all, x.ID); err != nil {
			return 0, err
		}
		there = false
	}
	generation := m.Generation
	if !there || !noted {
		if err := errors.Join(os.MkdirAll(staging, 0o700), os.MkdirAll(at, 0o700)); err != nil {
			return 0, err
		}
		pub, err := ctl.ControllerPublishVolume(ctx, &csi.ControllerPublishVolumeRequest{VolumeId: e.Place, NodeId: node, VolumeCapability: can, VolumeContext: e.Context})
		if err != nil {
			return 0, err
		}
		if _, err := nd.NodeStageVolume(ctx, &csi.NodeStageVolumeRequest{VolumeId: e.Place, PublishContext: pub.PublishContext, StagingTargetPath: staging, VolumeCapability: can, VolumeContext: e.Context, Secrets: secrets}); err != nil {
			return 0, err
		}
		if _, err := nd.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{VolumeId: e.Place, PublishContext: pub.PublishContext, StagingTargetPath: staging, TargetPath: at, VolumeCapability: can, VolumeContext: e.Context, Secrets: secrets}); err != nil {
			return 0, err
		}
		generation = w.d.note(at, &mounted{Profile: w.id, Place: e.Place})
	}
	if grow {
		if _, err := nd.NodeExpandVolume(ctx, &csi.NodeExpandVolumeRequest{VolumeId: e.Place, VolumePath: at, StagingTargetPath: staging, VolumeCapability: can, CapacityRange: &csi.CapacityRange{RequiredBytes: room}}); err != nil {
			return 0, err
		}
		e.SizeGb = x.SizeGb
		all[x.ID] = e
		if err := w.keepVolumes(all); err != nil {
			return 0, err
		}
	}
	if x.Machine {
		if err := w.help(time.Minute, "image", request{Base: at, Disks: []storage.Disk{x}}, nil); err != nil {
			return 0, err
		}
	}
	return generation, nil
}

// withdraw unmounts a volume and takes the access to it away again.
func (w *worker) withdraw(p api.StorageProfile, all index, id string) error {
	at, staging := w.diskDir(id), filepath.Join(w.d.dir, "staging", id)
	e, ok := all[id]
	if !ok {
		unmount(at)
		unmount(staging)
		w.d.note(at, nil)
		return nil
	}
	ctl, nd, err := w.d.csi.clients(w.id, p)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), calls)
	defer cancel()
	if _, err := nd.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{VolumeId: e.Place, TargetPath: at}); err != nil {
		return said(err)
	}
	unmount(at)
	if _, err := nd.NodeUnstageVolume(ctx, &csi.NodeUnstageVolumeRequest{VolumeId: e.Place, StagingTargetPath: staging}); err != nil {
		return said(err)
	}
	w.d.note(at, nil)
	_, _ = os.Remove(at), os.Remove(staging)
	_, err = ctl.ControllerUnpublishVolume(ctx, &csi.ControllerUnpublishVolumeRequest{VolumeId: e.Place, NodeId: node})
	return said(err)
}

// dropTrueNAS lets go of all volumes.
func (w *worker) dropTrueNAS(p storage.Profile) error {
	all, err := w.volumes()
	if err != nil {
		return err
	}
	var errs []error
	for _, path := range w.d.notedOf(w.id) {
		errs = append(errs, w.withdraw(p.Settings, maps.Clone(all), filepath.Base(path)))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	w.d.csi.drop(w.id)
	return nil
}

func (w *worker) deleteVolume(p storage.Profile, id string) error {
	all, err := w.volumes()
	if err != nil {
		return err
	}
	e, ok := all[id]
	if !ok {
		return errors.New("there is no such disk")
	}
	if _, ok := w.d.noted(w.diskDir(id)); ok {
		if err := w.withdraw(p.Settings, all, id); err != nil {
			return err
		}
	}
	ctl, _, err := w.d.csi.clients(w.id, p.Settings)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), calls)
	defer cancel()
	if _, err := ctl.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: e.Place}); err != nil {
		return said(err)
	}
	delete(all, id)
	return w.keepVolumes(all)
}
