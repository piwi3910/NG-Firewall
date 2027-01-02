package platform

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Restart ends a container of the user. Kubernetes then starts it afresh.
func (m *Manager) Restart(ctx context.Context, container string) error {
	return m.end(ctx, UserNamespace, func(app string) bool { return app == container })
}

// RestartModule starts the containers of a module afresh. For the platform it is
// Kubernetes itself, while all containers go on.
func (m *Manager) RestartModule(ctx context.Context, name string) error {
	if !m.enabled {
		return nil
	}
	if name == "platform" {
		if out, err := exec.CommandContext(ctx, "systemctl", "restart", "kvguard-platform.service").CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	apps := map[string][]string{"antivirus": {antivirusApp}, "dns-filter": {dnsEngine, dnsManager}, "ai-gateway": {aiGatewayApp}, backupModule: {veleroApp, nodeAgentApp}}[name]
	return m.end(ctx, SystemNamespace, func(app string) bool {
		return slices.Contains(apps, app) || name == "ips" && strings.HasPrefix(app, "ips-")
	})
}

// end deletes the pods of the apps that match.
func (m *Manager) end(ctx context.Context, namespace string, match func(app string) bool) error {
	if !m.enabled {
		return nil
	}
	c, err := newClient(filepath.Join(render.PlatformDir, "admin.yaml"))
	if err != nil {
		return fmt.Errorf("Kubernetes is not there: %w", err)
	}
	defer c.http.CloseIdleConnections()
	return c.end(ctx, namespace, match)
}

func (c *client) end(ctx context.Context, namespace string, match func(app string) bool) error {
	pods, err := c.pods(ctx, namespace)
	if err != nil {
		return fmt.Errorf("Kubernetes does not answer: %w", err)
	}
	found := false
	var errs []error
	for _, p := range pods {
		if match(p.Metadata.Labels[appLabel]) && p.Metadata.Deleting == nil {
			found = true
			errs = append(errs, c.remove(ctx, "Pod", namespace, p.Metadata.Name))
		}
	}
	if !found {
		return errors.New("it has no container to restart")
	}
	return errors.Join(errs...)
}
