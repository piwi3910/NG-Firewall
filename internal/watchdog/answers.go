package watchdog

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
)

// answers reports why nothing answers at a port. With a path it asks for a page, with or without
// encryption: whatever the certificate says, the program is alive.
func answers(ctx context.Context, address string, port int, path string) error {
	to := net.JoinHostPort(address, strconv.Itoa(port))
	if path == "" {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", to)
		if err != nil {
			return fmt.Errorf("port %d does not answer", port)
		}
		return c.Close()
	}
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // see above
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, scheme := range []string{"http", "https"} {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+to+path, nil)
		if err != nil {
			return err
		}
		resp, err := cl.Do(r)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 500 {
			return fmt.Errorf("port %d answers %s", port, resp.Status)
		}
		return nil
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("port %d gives no answer in time", port)
	}
	return fmt.Errorf("port %d does not answer", port)
}
