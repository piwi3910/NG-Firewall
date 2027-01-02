package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestMain(m *testing.M) {
	if s := os.Getenv("PROXY"); s != "" {
		at, bus, _ := strings.Cut(s, " ")
		if err := serve(at, bus); err != nil {
			panic(err)
		}
	}
	os.Exit(m.Run())
}

// adapter stands for BlueZ. It gives an open file, as BlueZ does for the values of a sensor.
type adapter struct{ f *os.File }

func (a adapter) Acquire() (dbus.UnixFD, uint16, *dbus.Error) {
	return dbus.UnixFD(a.f.Fd()), 23, nil
}

// With the real dbus-daemon and our rules for it.
func TestContainersReachOnlyBluetooth(t *testing.T) {
	daemon, err := exec.LookPath("dbus-daemon")
	if err != nil || os.Getuid() != 0 {
		t.Skip("this needs root and dbus-daemon")
	}
	dir, err := os.MkdirTemp("", "bus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // the proxy is another user
		t.Fatal(err)
	}
	b, err := os.ReadFile("../../packaging/files/bluetooth-bus.conf")
	if err != nil {
		t.Fatal(err)
	}
	bus, at, config := dir+"/bus", dir+"/system_bus_socket", dir+"/bus.conf"
	if err := os.WriteFile(config, []byte(strings.Replace(string(b), "/run/kvguard-bluetooth-bus/socket", bus, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	start := func(socket string, c *exec.Cmd) {
		t.Helper()
		c.Stderr = os.Stderr
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		for range 100 {
			if _, err := os.Stat(socket); err == nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("no %s", filepath.Base(socket))
	}
	start(bus, exec.Command(daemon, "--config-file="+config, "--nofork", "--nopidfile"))
	// The test program is where only root can read it.
	program := dir + "/proxy"
	if b, err = os.ReadFile("/proc/self/exe"); err == nil {
		err = os.WriteFile(program, b, 0o755) //nolint:gosec // another user runs it
	}
	if err != nil {
		t.Fatal(err)
	}
	proxy := exec.Command(program)
	proxy.Env, proxy.Dir = []string{"PROXY=" + at + " " + bus}, "/"
	// This user has to exist, or the bus refuses it.
	proxy.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	start(at, proxy)

	connect := func(socket, user string) *dbus.Conn {
		t.Helper()
		c, err := dbus.Connect("unix:path="+socket, dbus.WithAuth(dbus.AuthExternal(user)))
		if err != nil {
			t.Fatalf("%s cannot connect: %v", user, err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	bluez := connect(bus, "0")
	secret := filepath.Join(dir, "value")
	if err := os.WriteFile(secret, []byte("21.5"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(secret)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := bluez.Export(adapter{f}, "/org/bluez/hci0", "org.bluez.Test"); err != nil {
		t.Fatal(err)
	}
	if r, err := bluez.RequestName("org.bluez", dbus.NameFlagDoNotQueue); err != nil || r != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("BlueZ gets no name: %v %v", r, err)
	}

	// Root in the container is another user here. The proxy is not root.
	one, two := connect(at, "0"), connect(at, "1000")
	var fd dbus.UnixFD
	var size uint16
	if err := one.Object("org.bluez", "/org/bluez/hci0").Call("org.bluez.Test.Acquire", 0).Store(&fd, &size); err != nil {
		t.Fatalf("no answer from BlueZ: %v", err)
	}
	got := os.NewFile(uintptr(fd), "value")
	defer got.Close()
	value := make([]byte, 10)
	if n, _ := got.ReadAt(value, 0); string(value[:n]) != "21.5" || size != 23 {
		t.Errorf("the file has %q", value[:n])
	}
	// BlueZ calls programs too, for example to ask for a code.
	if err := one.Export(adapter{f}, "/agent", "org.bluez.Agent"); err != nil {
		t.Fatal(err)
	}
	if err := bluez.Object(one.Names()[0], "/agent").Call("org.bluez.Agent.Acquire", 0).Err; err != nil {
		t.Errorf("BlueZ cannot call a program: %v", err)
	}
	for what, err := range map[string]error{
		"take the place of BlueZ": func() error { _, err := two.RequestName("org.bluez", dbus.NameFlagReplaceExisting); return err }(),
		"have another name":       func() error { _, err := two.RequestName("org.example", 0); return err }(),
		"call another container":  two.Object(one.Names()[0], "/agent").Call("org.bluez.Agent.Acquire", 0).Err,
		"listen to everybody":     two.BusObject().Call("org.freedesktop.DBus.Monitoring.BecomeMonitor", 0, []string{}, uint32(0)).Err,
	} {
		if err == nil {
			t.Errorf("a container can %s", what)
		}
	}
}
