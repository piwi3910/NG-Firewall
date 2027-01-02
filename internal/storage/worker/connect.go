package worker

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	iscsiNames = "/etc/iscsi/initiatorname.iscsi"
	nvmeName   = "/etc/nvme/hostnqn"
	nvmeID     = "/etc/nvme/hostid"
	label      = "kuvryn-guard"
)

// block reports whether t gives a LUN, and no files.
func block(t api.StorageProfileType) bool {
	return t == api.StorageProfileTypeIscsi || t == api.StorageProfileTypeNvmeTcp
}

// connection changes when the profile has to be connected again. For a LUN it also tells
// which one that is, to let go of it.
func connection(p api.StorageProfile) string {
	if block(p.Type) {
		b, _ := json.Marshal([]any{p.Type, model.Str(p.Server), model.Str(p.Target), lunOf(p), digest(model.Str(p.Username), sealed(p))})
		return string(b)
	}
	return digest(string(p.Type), model.Str(p.Server), model.Str(p.Share), nfsVersion(p), model.Str(p.Username), sealed(p), fmt.Sprint(encrypted(p)))
}

// sealed tells one password from another. It gets into a file, so guessing what it was
// made from has to be slow. That is why each one is only made once.
func sealed(p api.StorageProfile) string {
	type made struct{ salt, password string }
	x := made{strings.Join([]string{string(p.Type), model.Str(p.Server), model.Str(p.Username)}, "\x00"), model.Str(p.Password)}
	if x.password == "" {
		return ""
	}
	if s, ok := seals.Load(x); ok {
		return s.(string)
	}
	s := fmt.Sprintf("%x", argon2.IDKey([]byte(x.password), []byte(x.salt), 1, 64<<10, 2, 16))
	seals.Store(x, s)
	return s
}

var seals sync.Map

func digest(l ...string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(l, "\x00"))))[:16]
}

func nfsVersion(p api.StorageProfile) string {
	if p.NfsVersion != nil && *p.NfsVersion != "" {
		return string(*p.NfsVersion)
	}
	return "4"
}

func encrypted(p api.StorageProfile) bool {
	return p.Encryption == nil || *p.Encryption != api.StorageProfileEncryptionOff
}

func lunOf(p api.StorageProfile) int {
	if p.Lun != nil {
		return *p.Lun
	}
	if p.Type == api.StorageProfileTypeNvmeTcp {
		return 1
	}
	return 0
}

// connect mounts the share or the LUN of p at the base.
func (w *worker) connect(p api.StorageProfile) error {
	if err := os.MkdirAll(w.base(), 0o700); err != nil {
		return err
	}
	if !block(p.Type) {
		return mountShare(p, w.base(), w.d.run, w.id, false)
	}
	dev, err := w.device(p)
	if err != nil {
		return err
	}
	return mountDevice(dev, w.base(), w.id)
}

var (
	// patienceNFS gives programs an error after about a minute without an answer.
	patienceNFS = []string{"softerr", "timeo=150", "retrans=3"}
	// shareSMB also leaves who may do what to the server, which only knows one user.
	shareSMB = []string{"noperm", "uid=0", "gid=0", "file_mode=0777", "dir_mode=0777", "mfsymlinks", "soft", "echo_interval=15"}
)

// mountShare mounts a share of NFS or SMB. All of its options give up after about two
// minutes, so a NAS that is away cannot block a program for ever.
func mountShare(p api.StorageProfile, at, run, id string, readOnly bool) error {
	options := []string{"nosuid", "nodev", "noatime"}
	if readOnly {
		options = append(options, "ro")
	}
	host := model.Str(p.Server)
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		host = "[" + host + "]"
	}
	var source, kind string
	if p.Type == api.StorageProfileTypeNfs {
		kind, source = "nfs", host+":"+model.Str(p.Share)
		options = append(options, "vers="+nfsVersion(p), "proto=tcp", "retry=0")
		options = append(options, patienceNFS...)
		if nfsVersion(p) == "3" {
			options = append(options, "nolock")
		}
	} else {
		kind, source = "cifs", "//"+host+"/"+strings.Trim(model.Str(p.Share), "/")
		user, domain := model.Str(p.Username), ""
		if d, u, ok := strings.Cut(user, `\`); ok {
			user, domain = u, d
		}
		b := "username=" + user + "\npassword=" + model.Str(p.Password) + "\n"
		if domain != "" {
			b += "domain=" + domain + "\n"
		}
		secrets := filepath.Join(run, "smb-"+id)
		if err := writeFile(secrets, []byte(b), 0o600); err != nil {
			return err
		}
		defer os.Remove(secrets)
		// The server decides what its user may do. Linux has only one owner to show.
		options = append(options, "credentials="+secrets)
		options = append(options, shareSMB...)
		if encrypted(p) {
			options = append(options, "seal")
		}
	}
	_, err := command(45*time.Second, nil, "mount", "-t", kind, "-o", strings.Join(options, ","), source, at)
	return explainMount(p, err)
}

// explainMount turns what the programs of Linux say into what is wrong with the profile.
func explainMount(p api.StorageProfile, err error) error {
	if err == nil {
		return nil
	}
	has := func(l ...string) bool {
		return slices.ContainsFunc(l, func(s string) bool { return strings.Contains(strings.ToLower(err.Error()), s) })
	}
	server, share := model.Str(p.Server), model.Str(p.Share)
	smb := p.Type == api.StorageProfileTypeSmb
	switch {
	case errors.Is(err, errSlow), has("timed out", "no route to host", "network is unreachable", "host is down", "error(115)", "error(112)"):
		return fmt.Errorf("%s does not answer", server)
	case has("connection refused", "error(111)"):
		return fmt.Errorf("%s refuses the connection. Turn on its service for %s", server, strings.ToUpper(string(p.Type)))
	case has("failed to resolve", "could not resolve", "name or service not known"):
		return fmt.Errorf("there is no address for the name %s", server)
	case smb && has("error(13)", "permission denied") && encrypted(p):
		return fmt.Errorf("%s refuses the user, the password or the encryption", server)
	case smb && has("error(13)", "permission denied"):
		return fmt.Errorf("%s refuses the user or the password", server)
	case smb && has("error(95)", "not supported"):
		return fmt.Errorf("%s does not support SMB 3 with encryption", server)
	case has("no such file", "error(2)", "no such device or address"):
		return fmt.Errorf("%s has no share %s", server, share)
	case has("access denied", "permission denied", "operation not permitted"):
		return fmt.Errorf("%s does not let this firewall use %s. Add the address of the firewall to the export", server, share)
	case has("protocol not supported", "not supported", "incorrect mount option") && p.Type == api.StorageProfileTypeNfs:
		return fmt.Errorf("%s does not support NFS version %s", server, nfsVersion(p))
	}
	l := strings.Split(strings.TrimSpace(err.Error()), "\n")
	return fmt.Errorf("%s: %s", server, l[0])
}

// portal is the address and the port of a LUN. Linux needs the address for NVMe.
func portal(p api.StorageProfile) (host, port string, err error) {
	port = "3260"
	if p.Type == api.StorageProfileTypeNvmeTcp {
		port = "4420"
	}
	host = model.Str(p.Server)
	if h, n, err := net.SplitHostPort(host); err == nil {
		host, port = h, n
	}
	host = strings.Trim(host, "[]")
	if _, err := netip.ParseAddr(host); err == nil {
		return host, port, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	l, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil || len(l) == 0 {
		return "", "", fmt.Errorf("there is no address for the name %s", host)
	}
	slices.SortStableFunc(l, func(a, b string) int { return cmp.Compare(strings.Count(a, ":"), strings.Count(b, ":")) })
	return l[0], port, nil
}

// initiator gives this firewall its name for storage systems, and returns it.
func (w *worker) initiator(t api.StorageProfileType) (string, error) {
	id, err := w.d.identity()
	if err != nil {
		return "", err
	}
	iqn := "iqn.2026-12.io.github.azrtydxb:kvguard-" + id[len(id)-12:]
	nqn := "nqn.2014-08.org.nvmexpress:uuid:" + id
	for file, text := range map[string]string{iscsiNames: "InitiatorName=" + iqn + "\n", nvmeName: nqn + "\n", nvmeID: id + "\n"} {
		if b, _ := os.ReadFile(file); string(b) == text {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			return "", err
		}
		if err := writeFile(file, []byte(text), 0o600); err != nil {
			return "", err
		}
		if file == iscsiNames {
			_, _ = command(20*time.Second, nil, "systemctl", "try-restart", "iscsid.service")
		}
	}
	if t == api.StorageProfileTypeNvmeTcp {
		return nqn, nil
	}
	return iqn, nil
}

// device connects to the LUN of p and returns its file in /dev.
func (w *worker) device(p api.StorageProfile) (string, error) {
	find := iscsiDisk
	if p.Type == api.StorageProfileTypeNvmeTcp {
		find = nvmeDisk
	}
	target, lun := model.Str(p.Target), lunOf(p)
	_, session := find(target, lun)
	if !session {
		host, port, err := portal(p)
		if err != nil {
			return "", err
		}
		login := w.iscsiLogin
		if p.Type == api.StorageProfileTypeNvmeTcp {
			login = w.nvmeConnect
		}
		if err := login(p, host, port); err != nil {
			return "", err
		}
	} else if p.Type == api.StorageProfileTypeIscsi {
		// The LUN can be larger by now, or new.
		_, _ = command(20*time.Second, nil, "iscsiadm", "-m", "node", "-T", target, "--rescan")
	}
	for range 50 {
		if name, _ := find(target, lun); name != "" {
			if _, err := os.Stat("/dev/" + name); err == nil {
				return "/dev/" + name, nil
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if p.Type == api.StorageProfileTypeNvmeTcp {
		return "", fmt.Errorf("%s has no namespace %d", target, lun)
	}
	return "", fmt.Errorf("%s has no LUN %d for this firewall", target, lun)
}

func read(path string) string {
	b, _ := os.ReadFile(path)
	return strings.TrimSpace(string(b))
}

// iscsiDisk finds the disk of a LUN, and whether there is a session with its target.
func iscsiDisk(target string, lun int) (name string, session bool) {
	return iscsiDiskIn("/sys", target, lun)
}

func iscsiDiskIn(sys, target string, lun int) (name string, session bool) {
	l, _ := filepath.Glob(sys + "/class/iscsi_session/session*")
	for _, s := range l {
		if read(s+"/targetname") != target {
			continue
		}
		session = true
		disks, _ := filepath.Glob(fmt.Sprintf("%s/device/target*/*:*:*:%d/block/*", s, lun))
		if len(disks) > 0 {
			return filepath.Base(disks[0]), true
		}
	}
	return "", session
}

var namespaceRE = regexp.MustCompile(`^nvme\d+n\d+$`)

// nvmeDisk finds the disk of a namespace, and whether its subsystem is connected.
func nvmeDisk(target string, number int) (name string, session bool) {
	return nvmeDiskIn("/sys", target, number)
}

func nvmeDiskIn(sys, target string, number int) (name string, session bool) {
	// With multipath the disk belongs to the subsystem, otherwise to the controller.
	for _, where := range []string{"/class/nvme-subsystem/nvme-subsys*", "/class/nvme/nvme*"} {
		l, _ := filepath.Glob(sys + where)
		for _, s := range l {
			if read(s+"/subsysnqn") != target {
				continue
			}
			if strings.HasPrefix(where, "/class/nvme/") {
				session = true
			}
			disks, _ := filepath.Glob(s + "/nvme*")
			for _, d := range disks {
				if namespaceRE.MatchString(filepath.Base(d)) && read(d+"/nsid") == strconv.Itoa(number) && name == "" {
					name = filepath.Base(d)
				}
			}
		}
	}
	return name, session
}

// linked reports whether the LUN of p can be reached now. Its file system does not know.
func linked(p api.StorageProfile) bool { return linkedIn("/sys", p.Type, model.Str(p.Target)) }

func linkedIn(sys string, t api.StorageProfileType, target string) bool {
	where, name, up := "/class/iscsi_session/session*", "targetname", "LOGGED_IN"
	if t == api.StorageProfileTypeNvmeTcp {
		where, name, up = "/class/nvme/nvme*", "subsysnqn", "live"
	}
	l, _ := filepath.Glob(sys + where)
	return slices.ContainsFunc(l, func(s string) bool { return read(s+"/"+name) == target && read(s+"/state") == up })
}

func (w *worker) iscsiLogin(p api.StorageProfile, host, port string) error {
	target, at := model.Str(p.Target), net.JoinHostPort(host, port)
	node := func(args ...string) error {
		_, err := command(50*time.Second, nil, "iscsiadm", append([]string{"-m", "node", "-T", target, "-p", at}, args...)...)
		return err
	}
	_ = node("-o", "delete") // what an earlier password left
	if err := node("-o", "new"); err != nil {
		return fmt.Errorf("iSCSI: %w", err)
	}
	settings := [][2]string{{"node.startup", "manual"}, {"node.session.timeo.replacement_timeout", strconv.Itoa(giveUp)}, {"node.conn[0].timeo.login_timeout", "10"}, {"node.session.initial_login_retry_max", "2"}}
	if u := model.Str(p.Username); u != "" {
		settings = append(settings, [2]string{"node.session.auth.authmethod", "CHAP"}, [2]string{"node.session.auth.username", u}, [2]string{"node.session.auth.password", model.Str(p.Password)})
	}
	for _, s := range settings {
		if err := node("-o", "update", "-n", s[0], "-v", s[1]); err != nil {
			return errors.New("iSCSI cannot be set up") // the error can have the password
		}
	}
	err := node("--login")
	if err == nil {
		return nil
	}
	_ = node("-o", "delete")
	return explainLogin(p, err)
}

func explainLogin(p api.StorageProfile, err error) error {
	server, text := model.Str(p.Server), strings.ToLower(err.Error())
	switch {
	case errors.Is(err, errSlow), strings.Contains(text, "timed out"), strings.Contains(text, "timeout"), strings.Contains(text, "cannot make connection"), strings.Contains(text, "no route"):
		return fmt.Errorf("%s does not answer", server)
	case strings.Contains(text, "refused"):
		return fmt.Errorf("%s refuses the connection. Turn on its service for %s", server, map[bool]string{true: "iSCSI", false: "NVMe over TCP"}[p.Type == api.StorageProfileTypeIscsi])
	case strings.Contains(text, "authorization") || strings.Contains(text, "authentication"):
		return fmt.Errorf("%s does not let this firewall use the target. Allow its name there, and check the user and the secret for CHAP", server)
	case strings.Contains(text, "no records found"), strings.Contains(text, "target not found"), strings.Contains(text, "non-existent"), strings.Contains(text, "not found"):
		return fmt.Errorf("%s has no target %s", server, model.Str(p.Target))
	}
	l := strings.Split(strings.TrimSpace(err.Error()), "\n")
	return fmt.Errorf("%s: %s", server, l[len(l)-1])
}

func (w *worker) nvmeConnect(p api.StorageProfile, host, port string) error {
	id, err := w.d.identity()
	if err != nil {
		return err
	}
	_, _ = command(20*time.Second, nil, "modprobe", "nvme-tcp")
	_, err = command(50*time.Second, nil, "nvme", "connect", "--transport=tcp", "--traddr="+host, "--trsvcid="+port, "--nqn="+model.Str(p.Target),
		"--hostnqn=nqn.2014-08.org.nvmexpress:uuid:"+id, "--hostid="+id, "--reconnect-delay=5", "--ctrl-loss-tmo="+strconv.Itoa(giveUp))
	if err == nil {
		return nil
	}
	text := strings.ToLower(err.Error())
	if strings.Contains(text, "input/output error") || strings.Contains(text, "access denied") || strings.Contains(text, "invalid argument") || strings.Contains(text, "connect invalid") {
		return fmt.Errorf("%s has no subsystem %s, or does not let this firewall use it. Allow its name there", model.Str(p.Server), model.Str(p.Target))
	}
	return explainLogin(p, err)
}

// disconnect lets go of the LUN of p, if it has one.
func (w *worker) disconnect(p api.StorageProfile) error {
	if !block(p.Type) {
		return nil
	}
	return w.leave(p.Type, model.Str(p.Target), lunOf(p))
}

// disconnectKey does so for settings of before.
func (w *worker) disconnectKey(key string) error {
	var l []json.RawMessage
	var kind, target string
	var lun int
	if json.Unmarshal([]byte(key), &l) != nil || len(l) < 4 {
		return nil
	}
	if err := errors.Join(json.Unmarshal(l[0], &kind), json.Unmarshal(l[2], &target), json.Unmarshal(l[3], &lun)); err != nil {
		return err
	}
	return w.leave(api.StorageProfileType(kind), target, lun)
}

// leave ends the session with a target, once nothing uses its disk any more. Programs
// that still write would lose what they wrote.
func (w *worker) leave(t api.StorageProfileType, target string, lun int) error {
	find := iscsiDisk
	if t == api.StorageProfileTypeNvmeTcp {
		find = nvmeDisk
	}
	name, session := find(target, lun)
	if !session {
		return nil
	}
	if name != "" && busy("/dev/"+name) {
		return errors.New("waiting until what used it has stopped")
	}
	var err error
	if t == api.StorageProfileTypeNvmeTcp {
		_, err = command(30*time.Second, nil, "nvme", "disconnect", "--nqn="+target)
	} else {
		if _, err = command(30*time.Second, nil, "iscsiadm", "-m", "node", "-T", target, "--logout"); err == nil {
			_, _ = command(30*time.Second, nil, "iscsiadm", "-m", "node", "-T", target, "-o", "delete")
		}
	}
	return err
}

// busy reports whether a file system on dev is still mounted somewhere, also if only a
// container has it.
func busy(dev string) bool {
	fd, err := unix.Open(dev, unix.O_RDONLY|unix.O_EXCL|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return errors.Is(err, unix.EBUSY)
	}
	_ = unix.Close(fd)
	return false
}

// filesystem says what is on dev: our file system, or nothing at all.
func filesystem(dev, id string) (ours, empty bool, err error) {
	out, err := command(30*time.Second, nil, "blkid", "-p", "-o", "export", dev)
	if errors.Is(err, errSlow) {
		return false, false, errors.New("the disk does not answer")
	}
	if len(bytes.TrimSpace(out)) == 0 {
		// blkid does not know everything, and what it does not know is no less valuable.
		start, err := command(30*time.Second, nil, "head", "-c", "1048576", dev)
		if err != nil {
			return false, false, fmt.Errorf("the disk cannot be read: %w", err)
		}
		return false, len(bytes.Trim(start, "\x00")) == 0, nil
	}
	return strings.Contains(string(out), "UUID="+id+"\n") && strings.Contains(string(out), "TYPE=ext4\n"), false, nil
}

// fileID is the number of the file system of a profile. So another firewall, or another
// profile, does not take it for its own.
func fileID(profile string) string {
	h := digest("file system", profile) + digest("of a profile", profile)
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-8" + h[17:20] + "-" + h[20:32]
}

// mountDevice mounts the file system on dev, and makes one first if there is nothing.
func mountDevice(dev, at, profile string) error {
	if busy(dev) {
		return errors.New("waiting until what used it has stopped")
	}
	id := fileID(profile)
	ours, empty, err := filesystem(dev, id)
	switch {
	case err != nil:
		return err
	case empty:
		// With mmp, a second machine that mounts it by mistake is refused.
		if _, err := command(10*time.Minute, nil, "mkfs.ext4", "-q", "-m", "0", "-L", label, "-U", id, "-O", "mmp", dev); err != nil {
			return fmt.Errorf("the disk cannot be formatted: %w", err)
		}
	case !ours:
		return errors.New("the disk is not empty, and its data is not of this storage profile. The firewall does not touch it. Use an empty disk")
	default:
		_, err := command(time.Hour, nil, "e2fsck", "-p", dev)
		var f *failed
		if errors.As(err, &f) || err != nil {
			var code interface{ ExitCode() int }
			if !errors.As(err, &code) || code.ExitCode() > 2 {
				return fmt.Errorf("the file system needs a repair by hand, with e2fsck %s: %w", dev, err)
			}
		}
		_, _ = command(10*time.Minute, nil, "resize2fs", dev) // the LUN can be larger by now
	}
	if _, err := command(3*time.Minute, nil, "mount", "-t", "ext4", "-o", "nosuid,nodev,noatime,errors=remount-ro", dev, at); err != nil {
		return fmt.Errorf("the disk cannot be mounted: %w", err)
	}
	return nil
}
