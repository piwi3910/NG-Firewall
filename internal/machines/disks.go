// Package machines makes the disks of virtual machines: it downloads the image of a
// system, or makes an empty disk.
package machines

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	gb      = 1 << 30
	maxDisk = 64 << 40
	// spare is what a new disk has to leave to everything else that is stored here.
	spare = 5 * gb
	// File is the name of each disk in its directory. KubeVirt wants it so.
	File = "disk.img"
	// owner is the user that runs machines in the image of KubeVirt.
	owner = 107
	// again is how long a download that failed waits. What can be over in a moment, such as
	// a DNS server that restarts, begins with soon and waits longer each time.
	again = 2 * time.Minute
	soon  = 5 * time.Second
	// patience is how long such a thing is no fault yet.
	patience = 2 * time.Minute
	// stalled is how long a server may send nothing.
	stalled = time.Minute
)

// Dir is where the disk called disk of a machine is.
func Dir(root, machine, disk string) string {
	// Like a companion of a container: no volume of a container has a colon in its name.
	return filepath.Join(root, machine, "disk:"+disk)
}

// Disks prepares disks below its root, in the background.
type Disks struct {
	root   string
	client *http.Client
	// Done is called when something is ready or went wrong.
	Done func()
	// free is replaced in tests.
	free func(dir string) (int64, error)

	mu   sync.Mutex
	jobs map[string]*job
}

type job struct {
	want   string // what it downloads
	cancel context.CancelFunc
	note   string
	err    error
	ended  time.Time
	wait   time.Duration // until the next try
	tries  int           // that failed in a row with something that can be over soon
	since  time.Time     // the first of them
}

// state is what to tell about j.
func (j *job) state() (string, error) {
	var p *passing
	if j.ended.IsZero() || !errors.As(j.err, &p) {
		return j.note, j.err
	}
	left := max(time.Until(j.ended.Add(j.wait)).Round(time.Second), time.Second)
	text := fmt.Sprintf("%s. The firewall tries again by itself in %d seconds", p.Error(), int(left.Seconds()))
	if time.Since(j.since) < patience {
		return text, nil
	}
	return "", errors.New(text)
}

// passing is an error that can be over at the next try.
type passing struct{ text string }

func (p *passing) Error() string { return p.text }

// explain says in plain words why host did not send a file.
func explain(err error, host string) error {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err // without the whole address
	}
	var dns *net.DNSError
	var n net.Error
	var op *net.OpError
	switch {
	case errors.Is(err, context.Canceled):
		return err
	case errors.As(err, &dns) && dns.IsNotFound:
		return fmt.Errorf("the download failed: there is no server called %s", host)
	case errors.As(err, &dns):
		return &passing{fmt.Sprintf("DNS does not answer at the moment, so the firewall does not find %s", host)}
	case errors.As(err, &n) && n.Timeout():
		return &passing{fmt.Sprintf("%s does not answer at the moment", host)}
	case errors.Is(err, syscall.ECONNREFUSED):
		return &passing{fmt.Sprintf("%s refuses the connection at the moment", host)}
	case errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH):
		return &passing{fmt.Sprintf("The firewall has no way to %s at the moment", host)}
	case errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.As(err, &op) && op.Op == "read":
		return &passing{fmt.Sprintf("The connection to %s broke off", host)}
	}
	return fmt.Errorf("the download failed: %w", err)
}

// New prepares disks below root.
func New(root string) *Disks {
	return &Disks{root: root, Done: func() {}, free: room, jobs: map[string]*job{}, client: &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 30 * time.Second, ResponseHeaderTimeout: stalled, MaxIdleConns: 2, IdleConnTimeout: time.Minute, ForceAttemptHTTP2: true,
	}}}
}

func room(dir string) (int64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return 0, err
	}
	return int64(s.Bavail) * s.Bsize, nil
}

// Installer is the directory of an installer. Another file gets another one, so a
// running machine keeps what it has in its drive.
func Installer(x api.VirtualMachine) string {
	h := sha256.Sum256([]byte(model.Str(x.Installer) + " " + model.Str(x.InstallerSha256)))
	return model.InstallerDisk + "-" + hex.EncodeToString(h[:4])
}

// Ready reports whether all disks of x are there. Otherwise it goes on with them, and
// says how far it is. An error is for the administrator to solve.
func (d *Disks) Ready(x api.VirtualMachine) (ready bool, note string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	type step struct {
		name string
		gb   int
		from string
		sum  string
	}
	steps := []step{{model.MainDisk, model.DiskGb(x), model.Str(x.Image), model.Str(x.ImageSha256)}}
	for _, e := range model.List(x.Disks) {
		if model.Str(e.Profile) != "" {
			continue // kvguard-storage makes those
		}
		steps = append(steps, step{name: e.Name, gb: e.SizeGb})
	}
	if model.Str(x.Installer) != "" {
		steps = append(steps, step{Installer(x), 0, *x.Installer, model.Str(x.InstallerSha256)})
	}
	for _, s := range steps {
		file := filepath.Join(Dir(d.root, x.Name, s.name), File)
		if i, err := os.Stat(file); err == nil {
			if s.gb == 0 || i.Size() >= int64(s.gb)*gb {
				continue
			}
			if err := d.fits(file, int64(s.gb)*gb); err != nil {
				return false, "", err
			}
			if err := os.Truncate(file, int64(s.gb)*gb); err != nil {
				return false, "", err
			}
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, "", err
		}
		if s.from == "" {
			if err := d.empty(file, int64(s.gb)*gb); err != nil {
				return false, "", err
			}
			continue
		}
		want := fmt.Sprint(s.from, " ", s.sum, " ", s.gb)
		j := d.jobs[file]
		if j != nil && j.want == want && (j.ended.IsZero() || time.Since(j.ended) < j.wait) {
			note, err := j.state()
			return false, note, err
		}
		if j != nil && j.ended.IsZero() {
			j.cancel() // it ends soon, and then its turn comes again
			return false, j.note, nil
		}
		ctx, cancel := context.WithCancel(context.Background())
		next := &job{want: want, cancel: cancel, note: "Downloading"}
		if j != nil && j.want == want {
			next.tries, next.since = j.tries, j.since
		}
		j = next
		d.jobs[file] = j
		go d.work(ctx, j, file, s.from, s.sum, int64(s.gb)*gb)
		return false, j.note, nil
	}
	return true, "", nil
}

// Again lets downloads of a machine that wait for their next try begin at once. It
// reports whether there is a download at all.
func (d *Disks) Again(machine string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	found := false
	for file, j := range d.jobs {
		if filepath.Base(filepath.Dir(filepath.Dir(file))) == machine {
			j.wait, found = 0, true
		}
	}
	return found
}

// Busy reports whether a download of a machine is going on, also while it stops.
func (d *Disks) Busy(machine string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for file, j := range d.jobs {
		if j.ended.IsZero() && filepath.Base(filepath.Dir(filepath.Dir(file))) == machine {
			return true
		}
	}
	return false
}

// Keep stops downloads for machines that are not in names, and forgets them.
func (d *Disks) Keep(names map[string]bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for file, j := range d.jobs {
		if !names[filepath.Base(filepath.Dir(filepath.Dir(file)))] {
			j.cancel()
			if !j.ended.IsZero() {
				delete(d.jobs, file)
			}
		}
	}
}

// fits refuses a disk of size at file for which there is no room. Disks grow with what is
// written to them, so this counts what all of them can still take.
func (d *Disks) fits(file string, size int64) error {
	if err := os.MkdirAll(d.root, 0o700); err != nil {
		return err
	}
	free, err := d.free(d.root)
	if err != nil {
		return err
	}
	need := size
	all, _ := filepath.Glob(filepath.Join(d.root, "*", "disk:*", File))
	for _, f := range all {
		if i, err := os.Stat(f); err == nil {
			rest := i.Size() - Taken(i)
			if f == file {
				rest = -Taken(i)
			}
			need += rest
		}
	}
	if free-spare < need {
		return fmt.Errorf("there is no room for a disk of %d GB. With what the other machines may still write, %d GB can be used here", size/gb, max(free-spare-need+size, 0)/gb)
	}
	return nil
}

// Taken is what a file takes on the drive.
func Taken(i fs.FileInfo) int64 {
	if s, ok := i.Sys().(*syscall.Stat_t); ok {
		return min(s.Blocks*512, i.Size())
	}
	return i.Size()
}

// TakenBy is Taken for the file at path, or 0 when it is not there.
func TakenBy(path string) int64 {
	i, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return Taken(i)
}

// create makes the directory and an empty file for a disk.
func create(file string) (*os.File, error) {
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	NoCopyOnWrite(dir)
	f, err := os.OpenFile(file, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if os.Geteuid() == 0 {
		err = errors.Join(os.Chown(dir, owner, owner), f.Chown(owner, owner))
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (d *Disks) empty(file string, size int64) error {
	if err := d.fits(file, size); err != nil {
		return err
	}
	f, err := create(file)
	if err != nil {
		return err
	}
	if err := errors.Join(f.Truncate(size), f.Close()); err != nil {
		return errors.Join(err, os.Remove(file))
	}
	return nil
}

func (d *Disks) work(ctx context.Context, j *job, file, from, sum string, size int64) {
	err := d.fetch(ctx, j, file, from, sum, size)
	j.cancel()
	d.mu.Lock()
	j.err, j.ended, j.note, j.wait = err, time.Now(), "", again
	var p *passing
	if !errors.As(err, &p) {
		j.tries = 0
	} else {
		if j.tries == 0 {
			j.since = j.ended
		}
		j.wait = min(soon<<min(j.tries/2, 10), again)
		j.tries++
	}
	if err == nil {
		delete(d.jobs, file)
	}
	d.mu.Unlock()
	d.Done()
}

func (d *Disks) say(j *job, format string, args ...any) {
	d.mu.Lock()
	j.note = fmt.Sprintf(format, args...)
	d.mu.Unlock()
}

// fetch downloads from and makes the disk of it. An installer has size 0 and stays as
// it is.
func (d *Disks) fetch(ctx context.Context, j *job, file, from, sum string, size int64) error {
	if size > 0 {
		if err := d.fits(file, size); err != nil {
			return err
		}
	}
	part, next := file+".download", file+".new"
	defer func() { _, _ = os.Remove(part), os.Remove(next) }()
	got, err := create(part)
	if err != nil {
		return err
	}
	defer got.Close()
	if err := d.download(ctx, j, got, from, sum); err != nil {
		return err
	}
	if size == 0 {
		if err := errors.Join(isISO(got), got.Sync()); err != nil {
			return err
		}
		return os.Rename(part, file)
	}
	out, err := create(next)
	if err != nil {
		return err
	}
	defer out.Close()
	if err := d.unpack(ctx, j, out, got, size); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	return os.Rename(next, file)
}

func (d *Disks) download(outer context.Context, j *job, to *os.File, from, sum string) error {
	ctx, cancel := context.WithCancel(outer)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, from, nil)
	if err != nil {
		return err
	}
	resp, err := d.client.Do(r)
	if err != nil {
		return explain(err, r.URL.Hostname())
	}
	defer resp.Body.Close()
	if s := resp.StatusCode; s >= 500 || s == http.StatusTooManyRequests || s == http.StatusRequestTimeout {
		return &passing{fmt.Sprintf("%s has a problem at the moment (%s)", resp.Request.URL.Hostname(), resp.Status)}
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the download failed: %s answers %s", resp.Request.URL.Host, resp.Status)
	}
	if r.URL.Scheme == "https" && resp.Request.URL.Scheme != "https" && sum == "" {
		return errors.New("the server sends on to an address with http, which nothing protects. Give the SHA-256 of the file")
	}
	h := sha256.New()
	in := &counter{in: resp.Body, hash: h, idle: time.AfterFunc(stalled, cancel), all: resp.ContentLength, tell: func(done, all int64) {
		if all > 0 {
			d.say(j, "Downloading, %d %% of %.1f GB", done*100/all, float64(all)/gb)
		} else {
			d.say(j, "Downloading, %.1f GB so far", float64(done)/gb)
		}
	}, room: func() error { return d.space() }}
	defer in.idle.Stop()
	if _, err := io.Copy(to, in); err != nil {
		if ctx.Err() != nil && outer.Err() == nil {
			return &passing{fmt.Sprintf("%s stopped sending", resp.Request.URL.Hostname())}
		}
		return explain(err, resp.Request.URL.Hostname())
	}
	if got := hex.EncodeToString(h.Sum(nil)); sum != "" && got != sum {
		return fmt.Errorf("the file is not the expected one: its SHA-256 is %s", got)
	}
	return nil
}

// space stops what would fill the drive.
func (d *Disks) space() error {
	if free, err := d.free(d.root); err != nil {
		return err
	} else if free < spare {
		return errors.New("the drive of the firewall is almost full")
	}
	return nil
}

// counter follows a download.
type counter struct {
	in        io.Reader
	hash      hash.Hash
	idle      *time.Timer
	done, all int64
	told      int64
	tell      func(done, all int64)
	room      func() error
}

func (c *counter) Read(b []byte) (int, error) {
	n, err := c.in.Read(b)
	c.idle.Reset(stalled)
	c.hash.Write(b[:n])
	if c.done += int64(n); c.done-c.told >= 16<<20 {
		c.told = c.done
		c.tell(c.done, c.all)
		if e := c.room(); e != nil {
			return n, e
		}
	}
	return n, err
}

func isISO(f io.ReaderAt) error {
	b := make([]byte, 5)
	if _, err := f.ReadAt(b, 32769); err != nil || string(b) != "CD001" {
		return errors.New("the installer is not an ISO file")
	}
	return nil
}

// unpack writes the system in got to a disk of size.
func (d *Disks) unpack(ctx context.Context, j *job, out, got *os.File, size int64) error {
	d.say(j, "Unpacking")
	start := make([]byte, 6)
	if _, err := got.ReadAt(start, 0); err != nil {
		return errors.New("the image is empty")
	}
	var packed io.Reader
	var err error
	switch {
	case bytes.HasPrefix(start, []byte("\xfd7zXZ\x00")):
		_, err = got.Seek(0, io.SeekStart)
		if err == nil {
			packed, err = xz.ReaderConfig{DictCap: 64 << 20}.NewReader(bufio.NewReaderSize(got, 1<<20))
		}
	case bytes.HasPrefix(start, []byte("\x1f\x8b")):
		_, err = got.Seek(0, io.SeekStart)
		if err == nil {
			packed, err = gzip.NewReader(bufio.NewReaderSize(got, 1<<20))
		}
	}
	if err != nil {
		return fmt.Errorf("the image cannot be unpacked: %w", err)
	}
	if packed != nil {
		// What is in there can be of either format.
		inner, err := create(out.Name() + ".part")
		if err != nil {
			return err
		}
		defer func() { _, _ = inner.Close(), os.Remove(inner.Name()) }()
		if err := d.copySparse(ctx, inner, packed, maxDisk); err != nil {
			return fmt.Errorf("the image cannot be unpacked: %w", err)
		}
		got = inner
		if _, err := got.ReadAt(start, 0); err != nil {
			return errors.New("the image is empty")
		}
	}
	switch {
	case bytes.HasPrefix(start, qcow2Magic):
		q, err := openQcow2(got)
		if err != nil {
			return err
		}
		if q.size > size {
			return tooSmall(q.size)
		}
		b := make([]byte, q.cluster)
		for n := int64(0); n*q.cluster < q.size; n++ {
			if n%256 == 0 {
				if err := errors.Join(ctx.Err(), d.space()); err != nil {
					return err
				}
				d.say(j, "Unpacking, %d %%", n*q.cluster*100/q.size)
			}
			some, err := q.read(n, b)
			if err != nil {
				return err
			}
			if at := n * q.cluster; some && !zeros(b) {
				if _, err := out.WriteAt(b[:min(q.cluster, q.size-at)], at); err != nil {
					return err
				}
			}
		}
	case isISO(got) == nil:
		return errors.New("this is an ISO file to install from. Enter it as the installer")
	case !bootable(got):
		return errors.New("this is not a disk image. Formats: qcow2 and raw, also packed with xz or gz")
	default:
		i, err := got.Stat()
		if err != nil {
			return err
		}
		if i.Size() > size {
			return tooSmall(i.Size())
		}
		if _, err := got.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := d.copySparse(ctx, out, got, size); err != nil {
			return err
		}
	}
	return out.Truncate(size)
}

func tooSmall(need int64) error {
	return fmt.Errorf("the disk is too small for this image. It needs %d GB or more", (need+gb-1)/gb)
}

// bootable looks for a partition table.
func bootable(f io.ReaderAt) bool {
	b := make([]byte, 520)
	_, err := f.ReadAt(b, 0)
	return err == nil && b[510] == 0x55 && b[511] == 0xaa
}

var nothing = make([]byte, 64<<10)

func zeros(b []byte) bool {
	for len(b) > 0 {
		n := min(len(b), len(nothing))
		if !bytes.Equal(b[:n], nothing[:n]) {
			return false
		}
		b = b[n:]
	}
	return true
}

// copySparse leaves out what is only zeros.
func (d *Disks) copySparse(ctx context.Context, out *os.File, in io.Reader, limit int64) error {
	b := make([]byte, 64<<10)
	for at, n := int64(0), 0; ; n++ {
		if n%1024 == 0 {
			if err := errors.Join(ctx.Err(), d.space()); err != nil {
				return err
			}
		}
		k, err := io.ReadFull(in, b)
		if at += int64(k); at > limit {
			return errors.New("the image is too large")
		}
		if k > 0 && !zeros(b[:k]) {
			if _, err := out.WriteAt(b[:k], at-int64(k)); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) && k < len(b) {
			// gzip and xz report a file that ends too early with the same error.
			if more, e := in.Read(b[:1]); more == 0 && errors.Is(e, io.EOF) {
				return out.Truncate(at)
			}
			return io.ErrUnexpectedEOF
		}
		if err != nil {
			return err
		}
	}
}
