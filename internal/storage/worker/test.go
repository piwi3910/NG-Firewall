package worker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

// Test tries the connection of p, and changes nothing on the storage system.
func Test(ctx context.Context, dir, state, run string, p storage.Profile) storage.Verdict {
	var text string
	var err error
	s := p.Settings
	switch s.Type {
	case api.StorageProfileTypeNfs, api.StorageProfileTypeSmb:
		text, err = testShare(s, run)
	case api.StorageProfileTypeIscsi, api.StorageProfileTypeNvmeTcp:
		text, err = testTarget(s, dir, state, run)
	default:
		text, err = testTrueNAS(ctx, s)
	}
	if err != nil {
		return storage.Verdict{Message: sentence(err.Error())}
	}
	return storage.Verdict{OK: true, Message: text}
}

func testShare(p api.StorageProfile, run string) (string, error) {
	at, err := os.MkdirTemp("", "storage-test-")
	if err != nil {
		return "", err
	}
	defer os.Remove(at)
	if err := mountShare(p, at, run, "test-"+filepath.Base(at), true); err != nil {
		return "", err
	}
	defer unmount(at)
	w := &worker{}
	var r checked
	if err := w.help(20*time.Second, "check", request{Base: at}, &r); err != nil {
		return "", err
	}
	return fmt.Sprintf("Connected. %d GB of %d GB are free", r.Free/gb, r.Size/gb), nil
}

// testTarget asks for the list of targets. Connecting to one could disturb what uses it.
func testTarget(p api.StorageProfile, dir, state, run string) (string, error) {
	w := &worker{d: New(dir, state, run, "")}
	name, err := w.initiator(p.Type)
	if err != nil {
		return "", err
	}
	host, port, err := portal(p)
	if err != nil {
		return "", err
	}
	var out []byte
	if p.Type == api.StorageProfileTypeIscsi {
		out, err = command(30*time.Second, nil, "iscsiadm", "-m", "discovery", "-t", "sendtargets", "-o", "nonpersistent", "-p", net.JoinHostPort(host, port))
	} else {
		_, _ = command(20*time.Second, nil, "modprobe", "nvme-tcp")
		id, e := w.d.identity()
		if e != nil {
			return "", e
		}
		out, err = command(30*time.Second, nil, "nvme", "discover", "--transport=tcp", "--traddr="+host, "--trsvcid="+port, "--hostnqn="+name, "--hostid="+id)
	}
	if err != nil {
		return "", explainLogin(p, err)
	}
	for f := range strings.FieldsSeq(string(out)) {
		if f == model.Str(p.Target) {
			return "The target is there, and is connected once the profile is committed. This firewall is " + name, nil
		}
	}
	return "", fmt.Errorf("%s answers, but shows no target %s to this firewall. Its name is %s", model.Str(p.Server), model.Str(p.Target), name)
}

// testTrueNAS signs in to the API and looks for the dataset.
func testTrueNAS(ctx context.Context, p api.StorageProfile) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t := &tls.Config{MinVersion: tls.VersionTLS12}
	if p.ServerTls != nil && *p.ServerTls == api.StorageProfileServerTlsNoVerify {
		t.InsecureSkipVerify = true
	} else if s := model.Str(p.Certificate); s != "" {
		t.RootCAs = x509.NewCertPool()
		if !t.RootCAs.AppendCertsFromPEM([]byte(s)) {
			return "", errors.New("the certificate is not in PEM format")
		}
	}
	server := model.Str(p.Server)
	conn, _, err := websocket.Dial(ctx, endpoint(p), &websocket.DialOptions{HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: t}}})
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	switch {
	case errors.As(err, &unknown):
		return "", fmt.Errorf("nobody known signed the certificate of %s. Add its certificate to the profile", server)
	case errors.As(err, &name):
		return "", fmt.Errorf("the certificate of %s is for another name", server)
	case err != nil && ctx.Err() != nil:
		return "", fmt.Errorf("%s does not answer", server)
	case err != nil:
		return "", fmt.Errorf("%s has no API of TrueNAS 25.10 or newer: %w", server, err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(8 << 20)
	n := 0
	call := func(out any, method string, params ...any) error {
		n++
		if err := wsjson.Write(ctx, conn, map[string]any{"jsonrpc": "2.0", "id": n, "method": method, "params": params}); err != nil {
			return err
		}
		for {
			var r struct {
				ID     *int            `json:"id"`
				Result json.RawMessage `json:"result"`
				Error  *struct {
					Message string `json:"message"`
					Data    struct {
						Reason string `json:"reason"`
					} `json:"data"`
				} `json:"error"`
			}
			if err := wsjson.Read(ctx, conn, &r); err != nil {
				return err
			}
			if r.ID == nil || *r.ID != n {
				continue
			}
			if r.Error != nil {
				if r.Error.Data.Reason != "" {
					return errors.New(r.Error.Data.Reason)
				}
				return errors.New(r.Error.Message)
			}
			return json.Unmarshal(r.Result, out)
		}
	}
	var login struct {
		Type string `json:"response_type"`
	}
	if err := call(&login, "auth.login_ex", map[string]any{"mechanism": "API_KEY_PLAIN", "username": model.Str(p.Username), "api_key": model.Str(p.ApiKey)}); err != nil {
		return "", err
	}
	if login.Type != "SUCCESS" {
		return "", fmt.Errorf("%s refuses the user or the API key", server)
	}
	path := model.Str(p.Pool) + "/" + model.Str(p.Dataset)
	var found []struct {
		ID string `json:"id"`
	}
	if err := call(&found, "pool.dataset.query", []any{[]any{"id", "=", path}}, map[string]any{"extra": map[string]any{"flat": true, "properties": []string{}}}); err != nil {
		return "", fmt.Errorf("the API key may not list datasets: %w", err)
	}
	if len(found) == 0 {
		return "", fmt.Errorf("%s has no dataset %s", server, path)
	}
	return "Connected, and the dataset " + path + " is there", nil
}
