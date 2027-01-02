package platform

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func aPod(t *testing.T, status string) pod {
	t.Helper()
	var p pod
	if err := json.Unmarshal([]byte(`{"metadata":{"labels":{"`+appLabel+`":"web"}},"status":`+status+`}`), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// bench judges one container and one module, and collects the events.
type bench struct {
	*Manager
	config model.Config
	said   []string
}

func newBench() *bench {
	b := &bench{Manager: New(true), config: model.Config{Containers: &[]api.Container{{Name: "web", Image: "x:1", Interface: "apps", WaitFor: model.Ptr("192.168.50.12:5432")}}}}
	b.publish = func(kind, name, _ string) { b.said = append(b.said, kind+" "+name) }
	return b
}

func (b *bench) see(t *testing.T, err error, pods ...pod) (container api.ContainerStatus, platform api.ModuleStatus) {
	b.judge(t.Context(), b.config, map[string][]pod{UserNamespace: pods}, err)
	return b.containers["web"], b.modules["platform"]
}

func TestWaitingContainerSaysSo(t *testing.T) {
	b := newBench()
	s, _ := b.see(t, nil, aPod(t, `{"initContainerStatuses":[{"name":"wait","state":{"running":{}}}],"containerStatuses":[{"state":{"waiting":{"reason":"PodInitializing"}}}]}`))
	if s.State != api.ModuleStateStarting || !strings.Contains(model.Str(s.Message), "192.168.50.12:5432") {
		t.Errorf("%+v %s", s, model.Str(s.Message))
	}
	s, _ = b.see(t, nil, aPod(t, `{"initContainerStatuses":[{"restartCount":3,"state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":7,"reason":"Error"}}}],"containerStatuses":[{"state":{"waiting":{"reason":"PodInitializing"}}}]}`))
	if s.State != api.ModuleStateFault || !strings.Contains(model.Str(s.Message), "code 7") {
		t.Errorf("a broken first step does not show: %+v", s)
	}
}

func TestCrashingContainerIsToldOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBench()
		runs := func(restarts int) pod {
			return aPod(t, fmt.Sprintf(`{"containerStatuses":[{"restartCount":%d,"state":{"running":{"startedAt":%q}}}]}`, restarts, time.Now().Format(time.RFC3339)))
		}
		crashed := aPod(t, `{"containerStatuses":[{"restartCount":1,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}`)
		ended := aPod(t, `{"containerStatuses":[{"restartCount":1,"state":{}}]}`)
		b.see(t, nil, runs(0))
		var last pod
		for i := range 5 {
			b.see(t, nil, crashed)
			last = runs(i + 1)
			if s, _ := b.see(t, nil, last); s.State != api.ModuleStateFault {
				t.Fatal("it counts as well at once:", s.State)
			}
			b.see(t, nil, ended)
		}
		if got := strings.Join(b.said, ", "); got != "container-fault web" {
			t.Error(got)
		}
		time.Sleep(2 * steady)
		if s, _ := b.see(t, nil, last); s.State != api.ModuleStateRunning {
			t.Error("it never recovers:", s.State)
		}
		// A new one passes through starting before it works.
		b.see(t, nil, crashed)
		b.see(t, nil)
		b.see(t, nil, runs(0))
		if got := strings.Join(b.said, ", "); got != "container-fault web, container-running web, container-fault web, container-running web" {
			t.Error(got)
		}
	})
}

// A restart of Kubernetes long after the last commit is not a fault at once.
func TestSlowStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBench()
		b.since = time.Now()
		b.see(t, nil)
		time.Sleep(time.Hour)
		if _, p := b.see(t, errStarting); p.State != api.ModuleStateStarting {
			t.Error("a fault at once:", p.State)
		}
		time.Sleep(slow + time.Second)
		if _, p := b.see(t, errStarting); p.State != api.ModuleStateFault {
			t.Error("no fault after a while:", p.State)
		}
		b.since = time.Now()
		if _, p := b.see(t, errStarting); p.State != api.ModuleStateStarting {
			t.Error("a new configuration gets no time:", p.State)
		}
		b.see(t, nil)
		if got := strings.Join(b.said, ", "); got != "module-fault platform, container-fault web, module-running platform" {
			t.Error(got)
		}
	})
}

func TestVolumesDoNotShare(t *testing.T) {
	for _, c := range []struct {
		all  []string
		want string
	}{{[]string{"/a/b"}, "a_b"}, {[]string{"/a_b"}, "a_b"}, {[]string{"/a/b", "/a_b"}, "a_b a%5Fb"}, {[]string{"/a_b", "/c", "/a/b"}, "a%5Fb c a_b"}} {
		var got []string
		for _, d := range c.all {
			got = append(got, volumeDir(c.all, d))
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%v: %s", c.all, s)
		}
	}
}
