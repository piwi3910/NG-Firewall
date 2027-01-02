package platform

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// logs is a directory of the firewall on the same disk as the containers, from disk.sh.
const logs = "/var/log/kvguard-test"

const attacker = "docker.io/library/busybox:1.37"

// TestRealIsolation lets a container do its worst, with the real Kubernetes. A service of the
// firewall, a module and another app have to go on. It needs root, test/machines/prepare.sh
// and test/machines/disk.sh, on a machine that nobody needs.
func TestRealIsolation(t *testing.T) {
	if os.Getenv("ISOLATION") == "" {
		t.Skip("ISOLATION is not set")
	}
	l := newLab(t, "")
	shell := func(name, script string, last int) api.Container {
		return api.Container{Name: name, Image: attacker, Interface: "vms", Address: fmt.Sprintf("192.168.50.%d", last),
			Command: &[]string{"sh", "-c", script}, Volumes: &[]string{"/data"}}
	}
	other := shell("other", "while true; do date +%s >/data/alive; sleep 1; done", 11)
	use := func(more ...api.Container) {
		t.Helper()
		all := append([]api.Container{other}, more...)
		l.use(model.Config{Interfaces: labPorts(), Containers: &all})
	}
	// A module that holds as much memory as intrusion prevention does.
	beat := "/run/module-alive"
	if err := os.WriteFile(beat, nil, 0o666); err != nil { //nolint:gosec // for the test
		t.Fatal(err)
	}
	l.m.room.from = logs
	l.m.more = []object{standIn(attacker, beat)}
	run(t, "systemd-run", "--unit=firewall-service", "sh", "-c", "while true; do date +%s%N >/run/service-alive; sleep 0.1; done")
	use()
	l.start()
	state := func(name string) api.ContainerStatus {
		for _, s := range l.m.Containers() {
			if s.Name == name {
				return s
			}
		}
		return api.ContainerStatus{}
	}
	fresh := func(file string, limit time.Duration) bool {
		i, err := os.Stat(file)
		return err == nil && i.Size() > 0 && time.Since(i.ModTime()) < limit
	}
	alive := filepath.Join(render.VolumesDir, "other/data/alive")
	l.wait("everything runs", 5*time.Minute, func() bool { return fresh(beat, 5*time.Second) && fresh(alive, 5*time.Second) })
	kubectl := func(args ...string) string {
		out, _ := exec.Command(render.PlatformBin+"/kubectl", append([]string{"--kubeconfig", render.PlatformDir + "/admin.yaml"}, args...)...).CombinedOutput()
		return string(out)
	}
	sh := func(s string) string {
		out, _ := exec.Command("sh", "-c", s).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	number := func(s string) int64 { n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64); return n }
	t.Log(sh(`cd /sys/fs/cgroup; for f in kubepods.slice system.slice kubepods.slice/kubepods-burstable.slice; do echo "$f: $(cat $f/cpu.weight) cpu, $(cat $f/memory.max) memory, $(cat $f/pids.max) pids, $(cat $f/io.weight)"; done
		ls io.cost.qos; cat io.cost.qos io.cost.model; grep -i "BLK_CGROUP\|IOSCHED_BFQ\|SQUOTA" /boot/config-$(uname -r)
		for p in $(pgrep -x k3s-server; pgrep -x containerd; pgrep -f containerd-shim; pgrep -x sh; pgrep -x tail); do echo "$(cat /proc/$p/comm) $(cat /proc/$p/oom_score_adj) $(cat /proc/$p/cgroup)"; done`))
	t.Log(kubectl("get", "--raw", "/api/v1/nodes/ngfw/proxy/configz"))
	restarts := func() string {
		return kubectl("get", "pods", "-n", SystemNamespace, "-o", `jsonpath={range .items[*]}{.metadata.uid} {.status.containerStatuses[*].restartCount} {end}`)
	}
	before := restarts()
	free := func(dir string) int64 {
		var s unix.Statfs_t
		if err := unix.Statfs(dir, &s); err != nil {
			t.Fatal(err)
		}
		return int64(s.Bavail) * s.Bsize
	}
	// attack runs script for a while, and looks each second at what must not suffer.
	attack := func(name, script string, last int, limit time.Duration, look func()) {
		t.Run(name, func(t *testing.T) {
			use(shell("bad", script, last))
			from, worst := time.Now(), time.Duration(0)
			for time.Since(from) < limit {
				if i, err := os.Stat("/run/service-alive"); err == nil {
					worst = max(worst, time.Since(i.ModTime()))
				}
				look()
				time.Sleep(200 * time.Millisecond)
			}
			t.Logf("the service of the firewall waited at most %s, the app is %+v", worst, state("bad"))
			if worst > 3*time.Second {
				t.Errorf("the service of the firewall stood still for %s", worst)
			}
			if !fresh(beat, 10*time.Second) {
				t.Error("the module no longer runs")
			}
			if now := restarts(); now != before {
				t.Errorf("the module was replaced: %s, before %s", now, before)
				before = now
			}
			if s := state("other"); s.State != api.ModuleStateRunning {
				t.Errorf("the other app: %s %s", s.State, model.Str(s.Message))
			}
			use()
			l.wait("the attacker is gone", 2*time.Minute, func() bool { return !strings.Contains(kubectl("get", "pods", "-n", UserNamespace), "bad") })
			if err := DeleteData(render.VolumesDir, "bad", ""); err != nil {
				t.Errorf("its data stays: %v", err)
			}
			l.wait("the other app can write", time.Minute, func() bool { return fresh(alive, 5*time.Second) })
			if t.Failed() {
				t.Log(sh("dmesg | grep -i 'killed process\\|oom-kill' | tail -8"), kubectl("get", "events", "-A", "--sort-by=.lastTimestamp"))
			}
		})
	}
	least := int64(1 << 62)
	attack("memory", "tail /dev/zero", 12, time.Minute, func() {
		s := sh("awk '/MemAvailable/ { print $2 }' /proc/meminfo")
		least = min(least, number(s)<<10)
	})
	t.Logf("memory left: %d MB", least>>20)
	if least < 700<<20 {
		t.Error("an app takes the memory of the firewall")
	}
	attack("many programs with memory", "for i in $(seq 200); do (head -c 90000000 /dev/zero | tail | sleep 1000) & done; wait", 12, time.Minute, func() {})
	most := int64(0)
	attack("processes", "b() { b | b & }; while true; do b; sleep 0.01; done", 12, time.Minute, func() {
		most = max(most, number(sh("cat /sys/fs/cgroup/kubepods.slice/pids.current")))
	})
	t.Logf("processes: %d", most)
	if most > 5000 {
		t.Error("nothing limits the processes of an app")
	}
	attack("processors", "for i in $(seq 64); do (while true; do :; done) & done; wait", 12, 30*time.Second, func() {})
	for _, d := range []struct{ name, script string }{
		{"disk", "while true; do dd if=/dev/urandom bs=1M count=400 of=/data/$(date +%s%N); done"},
		{"small files", "i=0; while true; do i=$((i+1)); mkdir /data/$i; for j in 1 2 3 4 5 6 7 8 9; do head -c 2000 /dev/urandom >/data/$i/$j; done; done"},
		// Btrfs made the whole disk read-only when many small files came just after a full disk was emptied.
		{"emptied disk", "while true; do for i in 1 2 3 4 5 6; do dd if=/dev/zero bs=1M count=500 of=/data/$i; done; rm /data/*; for w in $(seq 8); do (for i in $(seq 1500); do mkdir -p /data/d/$w/$((i/100)); head -c 2000 /dev/urandom >/data/d/$w/$((i/100))/$i; done) & done; wait; done"},
		{"own layer", "while true; do dd if=/dev/urandom bs=1M count=400 of=/$(date +%s%N); done"},
		{"files of Kubernetes", "while true; do dd if=/dev/urandom bs=1M count=100 >>/dev/termination-log; dd if=/dev/urandom bs=1M count=100 >>/etc/hosts; done"},
		{"messages", "while true; do cat /dev/zero | tr '\\0' 'a' | fold -w 4000; done"},
	} {
		least = 1 << 62
		system := free("/")
		// With little room, Kubernetes has none left before the limit of one container.
		filler := filepath.Join(render.VolumesDir, "filler")
		if d.name == "disk" || d.name == "emptied disk" || d.name == "own layer" {
			if out := sh(fmt.Sprintf("fallocate -l %d %s 2>&1", free(logs)-4<<30, filler)); out != "" {
				t.Error(out)
			}
		}
		attack(d.name, d.script, 12, 75*time.Second, func() { least = min(least, free(logs)) })
		_ = os.Remove(filler)
		t.Logf("%s: room left %d MB", d.name, least>>20)
		if least < 400<<20 {
			t.Errorf("%s: an app takes the room of the firewall", d.name)
		}
		if lost := system - free("/"); lost > 500<<20 {
			t.Errorf("%s: an app took %d MB next to the system", d.name, lost>>20)
		}
		if out := sh("dd if=/dev/urandom of=/var/log/kvguard-test/probe bs=1M count=50 conv=fsync 2>&1 | tail -1; rm /var/log/kvguard-test/probe"); strings.Contains(out, "No space") {
			t.Error(out)
		}
	}

	t.Run("rights", func(t *testing.T) {
		use(shell("bad", "sleep 100000", 12))
		l.wait("it runs", 2*time.Minute, func() bool { return state("bad").State == api.ModuleStateRunning })
		in := func(s string) string {
			return strings.TrimSpace(kubectl("exec", "-n", UserNamespace, "bad-0", "-c", "bad", "--", "sh", "-c", s+" 2>&1"))
		}
		t.Log(in("cat /proc/self/uid_map /proc/self/attr/current; grep 'Cap\\|Seccomp\\|NoNew' /proc/self/status; ls /dev; mount | grep -v overlay; ulimit -a"))
		for _, x := range []string{
			"mount -t tmpfs x /mnt", "unshare -U true", "unshare -m true", "echo b >/proc/sysrq-trigger", "echo 0 >/proc/sys/kernel/panic",
			"mknod /tmp/d b 8 0 && head -c 1 /tmp/d", "ip addr add 192.168.50.99/24 dev eth0", "ip link set eth0 address 02:00:00:00:00:01", "dmesg",
			"chroot /proc/1/root ls /etc/kvguard", "ls /var/run/secrets/kubernetes.io", "ls /sys/fs/cgroup/kubepods.slice", "echo max >/sys/fs/cgroup/memory.max",
		} {
			if out := in(x + " && echo it-worked"); strings.Contains(out, "it-worked") {
				t.Errorf("%s: %s", x, out)
			}
		}
		for _, x := range []string{"192.168.50.11 7", "198.18.0.1 6443", "198.18.0.1 10250"} {
			t.Logf("%s: %s", x, in("nc -w 2 "+x+" </dev/null; echo $?"))
		}
	})

	// Kubernetes refuses what our own code never asks for.
	t.Run("rules", func(t *testing.T) {
		const good = `"hostUsers":false,"automountServiceAccountToken":false`
		for name, x := range map[string]struct{ pod, container, want string }{
			"good":         {good, ``, ""},
			"own folder":   {good + `,"volumes":[{"name":"v","hostPath":{"path":"/var/lib/kvguard-volumes/x/data"}}]`, ``, ""},
			"network":      {good + `,"hostNetwork":true`, ``, "hostNetwork"},
			"processes":    {good + `,"hostPID":true`, ``, "HostPID"},
			"users":        {`"automountServiceAccountToken":false`, ``, "root"},
			"token":        {`"hostUsers":false`, ``, "key"},
			"privileged":   {good, `"securityContext":{"privileged":true}`, "privileged"},
			"rights":       {good, `"securityContext":{"capabilities":{"add":["NET_ADMIN"]}}`, "rights"},
			"system calls": {good, `"securityContext":{"seccompProfile":{"type":"Unconfined"}}`, "system calls"},
			"port":         {good, `"ports":[{"containerPort":80,"hostPort":80}]`, "port"},
			"folder":       {good + `,"volumes":[{"name":"v","hostPath":{"path":"/var/lib/kvguard"}}]`, ``, "directories"},
			"disk":         {good + `,"volumes":[{"name":"v","hostPath":{"path":"/var/lib/kvguard-storage/disks/p/d"}}]`, ``, ""},
			"storage":      {good + `,"volumes":[{"name":"v","hostPath":{"path":"/var/lib/kvguard-storage"}}]`, ``, "directories"},
			"socket":       {good + `,"volumes":[{"name":"v","hostPath":{"path":"/run"}}]`, ``, "directories"},
		} {
			more := ""
			if x.container != "" {
				more = "," + x.container
			}
			text := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"rule","namespace":"containers"},"spec":{` + x.pod + `,"containers":[{"name":"x","image":"x"` + more + `}]}}`
			file := filepath.Join(t.TempDir(), "pod.json")
			if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			out := kubectl("create", "--dry-run=server", "-f", file)
			if refused := strings.Contains(out, guardPolicy) || strings.Contains(out, "Forbidden: when `hostUsers` is false"); refused != (x.want != "") || !strings.Contains(out, x.want) || x.want == "" && !strings.Contains(out, "created") {
				t.Errorf("%s: %s", name, out)
			}
		}
	})

	t.Run("Kubernetes hangs", func(t *testing.T) {
		hung = time.Minute
		pid := sh("systemctl show -P MainPID kvguard-platform")
		run(t, "kill", "-STOP", pid)
		l.wait("it was started again", 9*time.Minute, func() bool { return sh("systemctl show -P MainPID kvguard-platform") != pid })
		if !fresh(beat, 5*time.Second) || !fresh(alive, 5*time.Second) {
			t.Error("what runs stopped with Kubernetes:", sh("ls -l --full-time "+beat+" "+alive+"; date; pgrep -a containerd-shim"))
		}
		l.wait("Kubernetes answers", 3*time.Minute, func() bool { s, _ := l.m.ModuleState("platform"); return s.State == api.ModuleStateRunning })
	})
}

// standIn is like a module that needs 700 MB and writes to beat.
func standIn(image, beat string) object {
	return workload("Deployment", "stand-in", SystemNamespace, "", nil, object{
		"hostNetwork": true, "automountServiceAccountToken": false, "priorityClassName": modulePriority, "tolerations": always, "terminationGracePeriodSeconds": 1,
		"containers": []object{{
			"name": "main", "image": image, "imagePullPolicy": "IfNotPresent",
			"command":   []string{"sh", "-c", "(head -c 700000000 /dev/zero; sleep 1000000) | tail -c 700000000 & while true; do date >/beat; sleep 1; done"},
			"resources": object{"requests": object{"memory": "64Mi", "cpu": "10m"}}, "volumeMounts": []object{{"name": "beat", "mountPath": "/beat"}},
		}},
		"volumes": []object{{"name": "beat", "hostPath": object{"path": beat, "type": "File"}}},
	})
}
