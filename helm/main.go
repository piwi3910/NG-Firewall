// Command kvguard-helm makes a file for Kubernetes of a Helm chart. Charts come from other
// people and can do much while they are read, so this is a program of its own: the control
// service starts it as a user without rights, with limits, and only takes the file.
//
// It reads one request from its input and writes one answer.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"helm.sh/helm/v4/pkg/action"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/loader"
	chart "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/cli"
	"helm.sh/helm/v4/pkg/registry"
	release "helm.sh/helm/v4/pkg/release/v1"
)

type request struct {
	// Archive is the chart itself. Otherwise it is fetched from Chart, or by this name from
	// Repository.
	Archive                    []byte
	Chart, Repository, Version string
	Name                       string // of the release, and its namespace. Empty means that of the chart
	Values                     string
	KubeVersion                string
}

type answer struct {
	Text string // the file for Kubernetes
	// Again is Text of a second time, if that is different. Charts make up passwords, and
	// this shows which they are.
	Again          string `json:",omitempty"`
	Chart, Version string
	Name           string
	Error          string `json:",omitempty"`
}

// queryRE finds the long keys in the addresses that registries lead to.
var queryRE = regexp.MustCompile(`\?[a-z_]+=[^"\s]+`)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	a, err := run(os.Stdin, os.Getenv("HOME"))
	if err != nil {
		a = answer{Error: queryRE.ReplaceAllString(err.Error(), "")}
	}
	if err := json.NewEncoder(os.Stdout).Encode(a); err != nil {
		os.Exit(1)
	}
}

func run(in io.Reader, home string) (answer, error) {
	var q request
	if err := json.NewDecoder(in).Decode(&q); err != nil {
		return answer{}, err
	}
	if home == "" {
		return answer{}, errors.New("HOME has to be an empty directory")
	}
	values, err := common.ReadValues([]byte(q.Values))
	if err != nil {
		return answer{}, fmt.Errorf("the values are not in YAML: %w", err)
	}
	version, err := common.ParseKubeVersion(q.KubeVersion)
	if err != nil {
		return answer{}, err
	}
	do := action.NewInstall(&action.Configuration{})
	do.DryRunStrategy, do.Replace, do.KubeVersion, do.Version = action.DryRunClient, true, version, q.Version
	do.DisableOpenAPIValidation, do.IncludeCRDs, do.RepoURL = true, true, q.Repository
	at := filepath.Join(home, "chart.tgz")
	if len(q.Archive) > 0 {
		if err := os.WriteFile(at, q.Archive, 0o600); err != nil {
			return answer{}, err
		}
	} else if at, err = fetch(do, q, home); err != nil {
		return answer{}, err
	}
	a, err := render(do, q, at, values)
	if err != nil {
		return answer{}, err
	}
	// The first time changes the values.
	if values, err = common.ReadValues([]byte(q.Values)); err != nil {
		return answer{}, err
	}
	b, err := render(do, q, at, values)
	if err == nil && a.Text != b.Text {
		a.Again = b.Text
	}
	return a, err
}

func render(do *action.Install, q request, at string, values common.Values) (answer, error) {
	loaded, err := loader.Load(at)
	if err != nil {
		return answer{}, fmt.Errorf("this is no chart: %w", err)
	}
	c, ok := loaded.(*chart.Chart)
	if !ok || c.Metadata == nil {
		return answer{}, errors.New("charts of this kind are not known here")
	}
	if c.Metadata.Type == "library" {
		return answer{}, errors.New("this chart is only a part for others")
	}
	if q.Name == "" {
		q.Name = c.Name()
	}
	do.ReleaseName, do.Namespace = q.Name, q.Name
	done, err := do.RunWithContext(context.Background(), c, values)
	if err != nil {
		return answer{}, err
	}
	r, ok := done.(*release.Release)
	if !ok {
		return answer{}, errors.New("Helm gave an unknown answer")
	}
	var b bytes.Buffer
	b.WriteString(r.Manifest)
	for _, h := range r.Hooks {
		fmt.Fprintf(&b, "\n---\n%s\n", h.Manifest)
	}
	return answer{Text: b.String(), Chart: c.Name(), Version: c.Metadata.Version, Name: q.Name}, nil
}

// fetch downloads the chart into home.
func fetch(do *action.Install, q request, home string) (string, error) {
	oci := registry.IsOCI(q.Chart)
	for _, s := range []string{q.Repository, q.Chart} {
		u, err := url.Parse(s)
		if err != nil {
			return "", err
		}
		if s == q.Chart && q.Repository != "" && !oci {
			// Helm takes a directory with this name first, if there is one.
			if u.Scheme != "" || strings.HasPrefix(s, "-") || strings.HasPrefix(s, ".") || strings.ContainsAny(s, `/\`) {
				return "", errors.New("with a repository, the chart is a name such as grafana")
			}
			continue
		}
		if s != "" && u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "oci" {
			return "", fmt.Errorf("%q is not an address that starts with https:// or oci://. Name the repository of the chart too", s)
		}
	}
	if q.Chart == "" {
		return "", errors.New("name a chart")
	}
	if oci && q.Repository != "" {
		return "", errors.New("the address of an oci:// chart is complete, so leave the repository out")
	}
	client, err := registry.NewClient(registry.ClientOptWriter(io.Discard), registry.ClientOptCredentialsFile(filepath.Join(home, "registry.json")))
	if err != nil {
		return "", err
	}
	do.SetRegistryClient(client)
	s := cli.New()
	s.RepositoryConfig, s.RepositoryCache, s.ContentCache = filepath.Join(home, "repositories.yaml"), filepath.Join(home, "cache"), filepath.Join(home, "content")
	s.PluginsDirectory = filepath.Join(home, "plugins")
	// It says on its output what it does, which is the place of the answer.
	out := os.Stdout
	os.Stdout = os.Stderr
	defer func() { os.Stdout = out }()
	at, err := do.LocateChart(q.Chart, s)
	if err != nil {
		return "", fmt.Errorf("the chart could not be fetched: %w", err)
	}
	return at, nil
}
