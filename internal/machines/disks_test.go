package machines

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// system is a small disk with a partition table, something that compresses, something
// that does not, and much that is empty.
func system() []byte {
	b := make([]byte, 5<<20)
	r := rand.NewChaCha8([32]byte{1})
	_, _ = r.Read(b[1<<20 : 1<<20+300000])
	copy(b[3<<20:], bytes.Repeat([]byte("linux "), 30000))
	b[510], b[511] = 0x55, 0xaa
	return b
}

func qemuImg(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("qemu-img", args...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// get prepares the disks of x until they are ready or failed.
func get(t *testing.T, d *Disks, x api.VirtualMachine) error {
	t.Helper()
	for range 1000 {
		ready, _, err := d.Ready(x)
		if err != nil || ready {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("it never ends")
	return nil
}

func TestImages(t *testing.T) {
	want, dir := system(), t.TempDir()
	raw := filepath.Join(dir, "raw")
	if err := os.WriteFile(raw, want, 0o600); err != nil {
		t.Fatal(err)
	}
	var packed, gz bytes.Buffer
	x, _ := xz.NewWriter(&packed)
	_, _ = x.Write(want)
	x.Close()
	g := gzip.NewWriter(&gz)
	_, _ = g.Write(want)
	g.Close()
	files := map[string][]byte{"raw": want, "xz": packed.Bytes(), "gz": gz.Bytes()}
	if _, err := exec.LookPath("qemu-img"); err == nil {
		for name, options := range map[string][]string{
			"v3": nil, "v2": {"-o", "compat=0.10"}, "small": {"-o", "cluster_size=4096"}, "deflate": {"-c"},
			"zstd": {"-c", "-o", "compression_type=zstd"}, "large": {"-c", "-o", "cluster_size=2M"},
		} {
			out := filepath.Join(dir, name)
			qemuImg(t, append(append([]string{"convert", "-f", "raw", "-O", "qcow2"}, options...), raw, out)...)
			files[name], _ = os.ReadFile(out)
		}
	} else {
		t.Log("without qemu-img, no qcow2 images are tried")
	}
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path[1:]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	defer h.Close()
	d := New(t.TempDir())
	d.free = func(string) (int64, error) { return 100 * gb, nil }
	for name, b := range files {
		sum := sha256.Sum256(b)
		m := api.VirtualMachine{Name: name, DiskGb: model.Ptr(1), Image: model.Ptr(h.URL + "/" + name), ImageSha256: model.Ptr(hex.EncodeToString(sum[:]))}
		if err := get(t, d, m); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		file := filepath.Join(Dir(d.root, name, model.MainDisk), File)
		got, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != gb || !bytes.Equal(got[:len(want)], want) || !zeros(got[len(want):]) {
			t.Errorf("%s: another system", name)
		}
		if n := TakenBy(file); n > int64(len(want)) {
			t.Errorf("%s: takes %d", name, n)
		}
		if left, _ := os.ReadDir(filepath.Dir(file)); len(left) != 1 {
			t.Errorf("%s: %v", name, left)
		}
	}

	// What is there stays, and only grows.
	m := api.VirtualMachine{Name: "raw", DiskGb: model.Ptr(2), Image: model.Ptr(h.URL + "/other"), Disks: &[]api.VirtualDisk{{Name: "data", SizeGb: 3}}}
	if err := get(t, d, m); err != nil {
		t.Fatal(err)
	}
	for disk, size := range map[string]int64{model.MainDisk: 2 * gb, "data": 3 * gb} {
		if i, err := os.Stat(filepath.Join(Dir(d.root, "raw", disk), File)); err != nil || i.Size() != size {
			t.Errorf("%s: %v %v", disk, i, err)
		}
	}

	iso := make([]byte, 40000)
	copy(iso[32769:], "CD001")
	files["iso"], files["text"], files["cut"] = iso, []byte(strings.Repeat("not found ", 200)), gz.Bytes()[:gz.Len()/2]
	for what, c := range map[string]struct {
		x    api.VirtualMachine
		want string
	}{
		"another file":   {api.VirtualMachine{Image: model.Ptr(h.URL + "/raw"), ImageSha256: model.Ptr(strings.Repeat("0", 64))}, "not the expected one"},
		"missing":        {api.VirtualMachine{Image: model.Ptr(h.URL + "/none")}, "404"},
		"an installer":   {api.VirtualMachine{Image: model.Ptr(h.URL + "/iso")}, "as the installer"},
		"a page":         {api.VirtualMachine{Image: model.Ptr(h.URL + "/text")}, "not a disk image"},
		"half":           {api.VirtualMachine{Image: model.Ptr(h.URL + "/cut")}, "unpacked"},
		"no installer":   {api.VirtualMachine{Installer: model.Ptr(h.URL + "/raw")}, "not an ISO"},
		"no room":        {api.VirtualMachine{DiskGb: model.Ptr(96)}, "no room"},
		"good installer": {api.VirtualMachine{Installer: model.Ptr(h.URL + "/iso")}, ""},
	} {
		c.x.Name = strings.ReplaceAll(what, " ", "-")
		err := get(t, d, c.x)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// An image can name files of the machine that opens it.
func TestHostileImages(t *testing.T) {
	image := func(change func(h []byte)) *bytes.Reader {
		h := make([]byte, 1<<17)
		copy(h, qcow2Magic)
		be := binary.BigEndian
		be.PutUint32(h[4:], 3)
		be.PutUint32(h[20:], 16)
		be.PutUint64(h[24:], 1<<20)
		be.PutUint32(h[36:], 1)
		be.PutUint64(h[40:], 1<<16)
		be.PutUint32(h[100:], 112)
		change(h)
		return bytes.NewReader(h)
	}
	if _, err := openQcow2(image(func([]byte) {})); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(h []byte){
		"another image below": func(h []byte) { h[15] = 200 },
		"data elsewhere":      func(h []byte) { h[79] = 4 },
		"huge":                func(h []byte) { h[24] = 0x7f },
		"many tables":         func(h []byte) { h[36] = 0xff },
		"few tables":          func(h []byte) { binary.BigEndian.PutUint64(h[24:], 1<<40) },
		"clusters":            func(h []byte) { h[23] = 40 },
		"table outside":       func(h []byte) { h[42] = 0xff },
		"encrypted":           func(h []byte) { h[35] = 1 },
	} {
		if _, err := openQcow2(image(change)); err == nil {
			t.Errorf("%s is taken", what)
		}
	}
	// A cluster that is said to be compressed, and points anywhere.
	q, err := openQcow2(image(func(h []byte) { h[1<<16+6] = 0x80; h[1<<15] = 0xff }))
	if err != nil {
		t.Fatal(err)
	}
	for n := range int64(16) {
		_, _ = q.read(n, make([]byte, q.cluster))
	}
}

// When DNS or the server is away for a moment, a download goes on by itself.
func TestDownloadsTryAgain(t *testing.T) {
	var down atomic.Int32
	down.Store(3)
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch down.Add(-1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 0:
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write([]byte("only a part"))
		default:
			_, _ = w.Write(system())
		}
	}))
	defer h.Close()
	d := New(t.TempDir())
	d.free = func(string) (int64, error) { return 1 << 40, nil }
	to, dial := strings.TrimPrefix(h.URL, "http://"), net.Dialer{}
	d.client.Transport = &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if down.CompareAndSwap(3, 2) {
			return nil, &net.OpError{Op: "dial", Err: &net.DNSError{Err: "read udp 127.0.0.1:50827->127.0.0.1:53: read: connection refused", Name: "images.example", Server: "127.0.0.1:53"}}
		}
		return dial.DialContext(ctx, network, to)
	}}
	x := api.VirtualMachine{Name: "a", DiskGb: model.Ptr(1), Image: model.Ptr("http://images.example/a.img")}
	seen := map[string]bool{}
	for range 2000 {
		ready, note, err := d.Ready(x)
		if err != nil {
			t.Fatal(err)
		}
		if ready {
			break
		}
		if a, _, ok := strings.Cut(note, ". The firewall tries again by itself in 5 seconds"); ok {
			seen[a] = true
			if !d.Again("a") || d.Again("b") {
				t.Fatal("somebody cannot ask for the next try")
			}
		} else if strings.Contains(note, "tries again") {
			seen[note] = true // the third wait is longer
			d.Again("a")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if ready, _, _ := d.Ready(x); !ready || len(seen) != 3 || !seen["DNS does not answer at the moment, so the firewall does not find images.example"] {
		t.Errorf("ready %v, and it said %v", ready, seen)
	}
}

func TestDownloadThatKeepsFailing(t *testing.T) {
	j := &job{err: &passing{"DNS does not answer"}, ended: time.Now(), wait: 40 * time.Second, since: time.Now()}
	if note, err := j.state(); err != nil || !strings.HasSuffix(note, "in 40 seconds") {
		t.Errorf("%q %v", note, err)
	}
	j.since = j.since.Add(-patience)
	if _, err := j.state(); err == nil {
		t.Error("it is no fault after a long time")
	}
	if err := explain(&net.DNSError{IsNotFound: true, Name: "a"}, "a"); errors.As(err, new(*passing)) {
		t.Errorf("a wrong name is over soon: %v", err)
	}
}
