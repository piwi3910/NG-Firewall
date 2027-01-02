package platform

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const (
	// imageStore has all images, ours and downloaded ones.
	imageStore = render.PlatformDir + "/agent/containerd"
	// pureFile says that there are no downloaded images in it. Firewalls from before this
	// file can have some, also if their containers and machines are long gone.
	pureFile = render.PlatformDir + "/no-downloads"
	// imagesAgain is how often downloaded images are looked through without a change.
	imagesAgain = time.Hour
)

// cleaning is what Run still has to clean up. The mutex of the manager protects it.
type cleaning struct {
	settled *model.Config // the configuration that stays, once that is known
	// gone are containers and machines whose data was deleted. Until their pod has
	// ended, it can make the directory again.
	gone   map[string]bool
	images bool // somebody changed something
	looked time.Time
}

func present(c model.Config, name string) bool {
	x, v := lookup(c, name)
	return x != nil || v != nil
}

// hasWorkloads also counts those that are switched off.
func hasWorkloads(c model.Config) bool {
	return len(model.Containers(c))+len(model.Machines(c)) > 0
}

// Kept is part of engine.Keeper.
func (m *Manager) Kept(c model.Config) {
	m.mu.Lock()
	before := m.cleaning.settled
	m.cleaning.settled, m.cleaning.images = &c, true
	m.mu.Unlock()
	if before != nil && m.Gone != nil {
		var l []string
		for _, x := range model.Machines(*before) {
			if !slices.ContainsFunc(model.Machines(c), func(y api.VirtualMachine) bool { return model.MachineAddress(x) == model.MachineAddress(y) }) {
				l = append(l, model.MachineAddress(x))
			}
		}
		if len(l) > 0 {
			m.Gone(l)
		}
	}
	if m.enabled {
		go oldInstallers(render.VolumesDir, c)
	}
	m.poke()
}

// Erase is part of engine.Eraser.
func (m *Manager) Erase(gone []engine.Gone) { m.erase(render.VolumesDir, gone) }

func (m *Manager) erase(dir string, gone []engine.Gone) {
	for _, x := range gone {
		m.mu.Lock()
		again := present(m.config, x.Name)
		if !again {
			if m.cleaning.gone == nil {
				m.cleaning.gone = map[string]bool{}
			}
			m.cleaning.gone[x.Name] = true
		}
		m.mu.Unlock()
		if again {
			// Something else has this name by now, and uses what is there.
			slog.Warn("the data of a deleted container or virtual machine stays, because another one has its name", "name", x.Name)
			continue
		}
		m.deleting.Go(func() {
			size := measure(filepath.Join(dir, x.Name)).used
			if err := DeleteData(dir, x.Name, ""); err == nil {
				m.Log("cleanup-data", x.Name, fmt.Sprintf("The data of %s, which was deleted, is gone for good. That freed %s", x.Name, sizeText(size)))
			} else if !errors.Is(err, fs.ErrNotExist) {
				slog.Error("the data of a deleted container or virtual machine stays", "name", x.Name, "error", err)
			}
		})
	}
	m.poke()
}

// returns notes that new data is coming for name, which must stay.
func (m *Manager) returns(name string) {
	m.mu.Lock()
	delete(m.cleaning.gone, name)
	m.mu.Unlock()
}

// sweep deletes what the last moments of a deleted container or machine wrote. ends
// tells whether nothing of it runs any more.
func (m *Manager) sweep(dir string, ends func(name string) bool) {
	m.mu.Lock()
	l := slices.Collect(maps.Keys(m.cleaning.gone))
	m.mu.Unlock()
	for _, name := range l {
		if !ends(name) {
			continue
		}
		m.mu.Lock()
		// It can have come back meanwhile.
		if m.cleaning.gone[name] && !present(m.config, name) {
			if err := DeleteData(dir, name, ""); err != nil && !errors.Is(err, fs.ErrNotExist) {
				slog.Warn("the data of a deleted container or virtual machine stays", "name", name, "error", err)
			}
		}
		delete(m.cleaning.gone, name)
		m.mu.Unlock()
	}
}

// clean takes away what nothing uses any more, while Kubernetes runs.
func (m *Manager) clean(ctx context.Context, c model.Config, pods map[string][]pod) {
	m.sweep(render.VolumesDir, func(name string) bool {
		return !m.virtual.disks.Busy(name) && !slices.ContainsFunc(pods[UserNamespace], func(p pod) bool { return p.Metadata.Labels[appLabel] == name })
	})
	m.mu.Lock()
	settled, due := m.cleaning.settled, m.cleaning.images || time.Since(m.cleaning.looked) > imagesAgain
	m.mu.Unlock()
	if hasWorkloads(c) {
		_ = os.Remove(pureFile)
	}
	if settled == nil || !due {
		return
	}
	m.mu.Lock()
	m.cleaning.images, m.cleaning.looked = false, time.Now()
	m.mu.Unlock()
	waits, err := m.dropImages(ctx, c, *settled)
	if err != nil {
		slog.Warn("images that nothing uses stay", "error", err)
	}
	if waits {
		m.mu.Lock()
		m.cleaning.images = true
		m.mu.Unlock()
	}
}

// image is a name of an image in the store of containerd. Several can have one digest.
type image struct{ name, digest string }

// imagesOf reads the list that ctr prints.
func imagesOf(list string) []image {
	var out []image
	for l := range strings.Lines(list) {
		if f := strings.Fields(l); len(f) > 2 && strings.HasPrefix(f[2], "sha256:") {
			out = append(out, image{f[0], f[2]})
		}
	}
	return out
}

// fullName is how containerd calls an image.
func fullName(s string) string {
	name, digest, pinned := strings.Cut(s, "@")
	if first, _, ok := strings.Cut(name, "/"); !ok {
		name = "docker.io/library/" + name
	} else if !strings.ContainsAny(first, ".:") && first != "localhost" {
		name = "docker.io/" + name
	} else if rest, ok := strings.CutPrefix(name, "docker.io/"); ok && !strings.Contains(rest, "/") {
		name = "docker.io/library/" + rest
	}
	if pinned {
		return name + "@" + digest
	}
	if !strings.Contains(name[strings.LastIndex(name, "/"):], ":") {
		name += ":latest"
	}
	return name
}

// unused returns the names of images that are not wanted, by name or digest. waits is
// set when only something that still runs has one.
func unused(all []image, wanted, running []string) (names []string, waits bool) {
	// An image can have a name with a tag, one with its digest, and one with its number.
	digests := func(l []string) map[string]bool {
		out := map[string]bool{}
		for _, s := range l {
			if _, d, ok := strings.Cut(s, "@"); ok {
				out[d] = true
				continue
			}
			for _, i := range all {
				if i.name == s || i.name == fullName(s) {
					out[i.digest] = true
				}
			}
		}
		return out
	}
	want, run := digests(wanted), digests(running)
	for _, i := range all {
		switch {
		case want[i.digest]:
		case run[i.digest]:
			waits = true
		default:
			names = append(names, i.name)
		}
	}
	return names, waits
}

// wantedImages lists the images that the configurations and the packages need.
func wantedImages(configs ...model.Config) []string {
	out := []string{render.PauseImage}
	for _, p := range packages {
		if mod, err := readModule(p.module); err == nil {
			out = append(out, mod.Image)
		}
	}
	for _, c := range configs {
		for _, x := range model.Containers(c) {
			out = append(out, x.Image)
			for _, y := range model.Companions(x) {
				out = append(out, y.Image)
			}
		}
		if len(model.Machines(c)) > 0 {
			for n := range kubevirtImages {
				out = append(out, kubevirtImage(n))
			}
		}
	}
	return out
}

func ctr(ctx context.Context, args ...string) ([]byte, error) {
	args = append([]string{"-a", "/run/k3s/containerd/containerd.sock", "-n", "k8s.io", "images"}, args...)
	return output(exec.CommandContext(ctx, render.PlatformBin+"/ctr", args...))
}

func (m *Manager) dropImages(ctx context.Context, configs ...model.Config) (waits bool, err error) {
	pods, err := m.client.allPods(ctx)
	if err != nil {
		return true, err
	}
	var running []string
	for _, p := range pods {
		for _, x := range slices.Concat(p.Status.First, p.Status.Containers) {
			running = append(running, x.ImageID)
		}
		// KubeVirt goes in steps, and may need its images until the last one.
		if p.Metadata.Namespace == kubevirtNamespace {
			for n := range kubevirtImages {
				running = append(running, kubevirtImage(n))
			}
		}
	}
	list, err := ctr(ctx, "ls")
	if err != nil {
		return true, err
	}
	names, waits := unused(imagesOf(string(list)), wantedImages(configs...), running)
	if len(names) == 0 {
		return waits, nil
	}
	before := measure(imageStore).used
	if _, err := ctr(ctx, append([]string{"rm", "--sync"}, names...)...); err != nil {
		return waits, err
	}
	m.images = map[string]bool{}
	slog.Info("deleted images that nothing uses", "images", names)
	m.sayImages(before - measure(imageStore).used)
	return waits, nil
}

// sayImages puts in the log that images went. Containers write meanwhile, so what that
// freed is not exact, and can look like nothing.
func (m *Manager) sayImages(freed int64) {
	text := "Downloaded images that no container or virtual machine uses any more were deleted"
	if freed > 0 {
		text += ". That freed " + sizeText(freed)
	}
	m.Log("cleanup-images", "images", text)
}

func sizeText(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	}
	return fmt.Sprintf("%d kB", (n+999)/1000)
}

// cleanStopped is clean for when Kubernetes is not needed. containerd does not run then,
// so the whole store of images goes. Those of the modules are in their packages.
func (m *Manager) cleanStopped(ctx context.Context, c model.Config) {
	m.mu.Lock()
	settled, waiting := m.cleaning.settled, len(m.cleaning.gone) > 0
	m.mu.Unlock()
	_, err := os.Stat(pureFile)
	images := errors.Is(err, fs.ErrNotExist) && settled != nil && !hasWorkloads(c) && !hasWorkloads(*settled) && !render.NeedsPlatform(*settled)
	if !waiting && !images || !stopped(ctx) {
		return
	}
	m.sweep(render.VolumesDir, func(name string) bool { return !m.virtual.disks.Busy(name) })
	if !images {
		return
	}
	if b, err := os.ReadFile("/proc/mounts"); err != nil || strings.Contains(string(b), " "+imageStore) {
		return // something still uses it
	}
	freed, err := dropStore(imageStore, pureFile)
	if err != nil {
		slog.Warn("images that nothing uses stay", "error", err)
		return
	}
	if freed > 0 {
		m.sayImages(freed)
	}
}

// dropStore deletes the whole store of images, notes that in the file pure, and tells
// what it took.
func dropStore(store, pure string) (int64, error) {
	old := store + trash
	// The firewall can have stopped halfway the last time.
	if err := os.RemoveAll(old); err != nil {
		return 0, err
	}
	if err := os.Rename(store, old); errors.Is(err, fs.ErrNotExist) {
		if _, err := os.Stat(filepath.Dir(pure)); errors.Is(err, fs.ErrNotExist) {
			return 0, nil // Kubernetes never ran
		}
		return 0, os.WriteFile(pure, nil, 0o600)
	} else if err != nil {
		return 0, err
	}
	freed := measure(old).used
	if err := os.RemoveAll(old); err != nil {
		return 0, err
	}
	return freed, os.WriteFile(pure, nil, 0o600)
}

// stopped reports whether Kubernetes and all containers have ended.
func stopped(ctx context.Context) bool {
	for _, u := range []string{"kvguard-platform.service", "kvguard-containers.service"} {
		out, err := exec.CommandContext(ctx, "systemctl", "show", "-P", "ActiveState", u).Output()
		if s := strings.TrimSpace(string(out)); err != nil || s != "inactive" && s != "failed" {
			return false
		}
	}
	return true
}

// allPods lists those of all namespaces.
func (c *client) allPods(ctx context.Context) ([]pod, error) {
	var l struct {
		Items []pod `json:"items"`
	}
	return l.Items, c.do(ctx, http.MethodGet, "/api/v1/pods", nil, &l)
}

// Stored counts the backups that have the container or virtual machine called name.
func (b *Backups) Stored(name string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, x := range b.stored {
		if slices.ContainsFunc(x.Workloads, func(w api.StoredWorkload) bool { return w.Name == name && w.Stored }) {
			n++
		}
	}
	return n
}
