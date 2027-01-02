package deviceplugin

import (
	"context"
	"fmt"
	"sync/atomic"

	"google.golang.org/grpc"
	plugin "k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1"
)

// server offers one device.
type server struct {
	plugin.UnimplementedDevicePluginServer
	socket string
	copies int
	give   atomic.Pointer[func() (*Answer, error)]
	grpc   *grpc.Server
	ended  chan struct{}
}

func (s *server) stop() {
	close(s.ended)
	s.grpc.Stop() // also removes the socket
}

func (s *server) GetDevicePluginOptions(context.Context, *plugin.Empty) (*plugin.DevicePluginOptions, error) {
	return &plugin.DevicePluginOptions{}, nil
}

// ListAndWatch says that all copies are there. That stays so without the device: an app
// should start and say that its stick is missing, and not wait for ever.
func (s *server) ListAndWatch(_ *plugin.Empty, to grpc.ServerStreamingServer[plugin.ListAndWatchResponse]) error {
	r := &plugin.ListAndWatchResponse{}
	for i := range s.copies {
		r.Devices = append(r.Devices, &plugin.Device{ID: fmt.Sprint(i), Health: plugin.Healthy})
	}
	if err := to.Send(r); err != nil {
		return err
	}
	select {
	case <-s.ended:
	case <-to.Context().Done():
	}
	return nil
}

func (s *server) Allocate(_ context.Context, r *plugin.AllocateRequest) (*plugin.AllocateResponse, error) {
	out := &plugin.AllocateResponse{}
	for range r.ContainerRequests {
		a, err := (*s.give.Load())()
		if err != nil {
			return nil, err
		}
		out.ContainerResponses = append(out.ContainerResponses, a)
	}
	return out, nil
}
