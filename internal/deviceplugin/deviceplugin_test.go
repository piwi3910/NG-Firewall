package deviceplugin

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	plugin "k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1"
)

// kubelet takes registrations as the real one does.
type kubelet struct {
	plugin.UnimplementedRegistrationServer
	asked chan *plugin.RegisterRequest
}

func (k *kubelet) Register(_ context.Context, r *plugin.RegisterRequest) (*plugin.Empty, error) {
	k.asked <- r
	return &plugin.Empty{}, nil
}

func (k *kubelet) start(t *testing.T, dir string) *grpc.Server {
	t.Helper()
	l, err := net.Listen("unix", filepath.Join(dir, "kubelet.sock"))
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	plugin.RegisterRegistrationServer(s, k)
	go func() { _ = s.Serve(l) }()
	t.Cleanup(s.Stop)
	return s
}

func TestPlugins(t *testing.T) {
	dir := t.TempDir()
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	p := New(dir)
	defer p.Stop()
	give := func(path string) map[string]Device {
		return map[string]Device{"zigbee": {Copies: 1, Give: func() (*Answer, error) {
			return &Answer{Devices: []*File{{HostPath: path, ContainerPath: path, Permissions: "rw"}}}, nil
		}}}
	}
	if err := p.Keep(ctx, give("/dev/a")); err == nil {
		t.Error("it offers devices to nobody")
	}
	k := &kubelet{asked: make(chan *plugin.RegisterRequest, 9)}
	first := k.start(t, dir)
	keep := func(path string) {
		t.Helper()
		if err := p.Keep(ctx, give(path)); err != nil {
			t.Fatal(err)
		}
	}
	keep("/dev/a")
	r := <-k.asked
	if r.ResourceName != "kvguard.local/zigbee" {
		t.Errorf("it is called %s", r.ResourceName)
	}
	c, err := grpc.NewClient("unix://"+filepath.Join(dir, r.Endpoint), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	device := plugin.NewDevicePluginClient(c)
	watch, err := device.ListAndWatch(ctx, &plugin.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if l, err := watch.Recv(); err != nil || len(l.Devices) != 1 || l.Devices[0].Health != plugin.Healthy {
		t.Errorf("it offers %v, %v", l, err)
	}
	// The same offer is not made twice, and gives what is there at that moment.
	keep("/dev/b")
	a, err := device.Allocate(ctx, &plugin.AllocateRequest{ContainerRequests: []*plugin.ContainerAllocateRequest{{DevicesIds: []string{"0"}}}})
	if err != nil || len(a.ContainerResponses) != 1 || a.ContainerResponses[0].Devices[0].HostPath != "/dev/b" {
		t.Errorf("it gives %v, %v", a, err)
	}
	if len(k.asked) != 0 {
		t.Error("it registers again without a reason")
	}
	// Kubernetes removes all sockets when it starts.
	first.Stop()
	if err := os.Remove(filepath.Join(dir, r.Endpoint)); err != nil {
		t.Fatal(err)
	}
	k.start(t, dir)
	keep("/dev/b")
	<-k.asked
	if err := p.Keep(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, r.Endpoint)); err == nil {
		t.Error("a device that nobody has is still on offer")
	}
}
