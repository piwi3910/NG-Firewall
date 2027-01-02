package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func cloudflaredStatus(ctx context.Context, i api.Interface, st *api.VpnStatus) {
	_, program, ok := model.PublisherAddress(i)
	if !ok {
		return
	}
	peer := api.VpnPeerStatus{Name: "Cloudflare", Addresses: []string{}}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	problem := "The Cloudflare Tunnel service does not answer"
	if n, err := cloudflaredReady(ctx, fmt.Sprintf("http://%s:%d/ready", program.Addr(), render.CloudflaredPort)); err == nil {
		peer.Connected = n > 0
		problem = "Not connected to Cloudflare. It needs a policy to the internet for UDP or TCP port 7844, and a valid token"
	}
	if !peer.Connected {
		st.Error = &problem
	}
	st.Peers = append(st.Peers, peer)
}

// cloudflaredReady returns the number of connections to Cloudflare.
func cloudflaredReady(ctx context.Context, url string) (int, error) {
	b, err := ask(ctx, url, "")
	if err != nil {
		return 0, err
	}
	var out struct{ ReadyConnections int }
	err = json.Unmarshal(b, &out)
	return out.ReadyConnections, err
}

// ask reads what a local service says about itself. It may also do so with an
// error, such as that it is not ready.
func ask(ctx context.Context, url, token string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("X-ZT1-Auth", token)
	}
	res, err := (&http.Transport{DisableKeepAlives: true}).RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	return io.ReadAll(io.LimitReader(res.Body, 4<<20))
}
