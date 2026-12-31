package update

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

const maxList = 4 << 20

// offer is a version that a list has. The list has no signature: it only says
// where to look, and what counts is the signed manifest of the update itself.
type offer struct {
	Version      string    `json:"version"`
	Architecture string    `json:"architecture"`
	Built        time.Time `json:"built"`
	Security     bool      `json:"security"`
	URL          string    `json:"url"` // may be relative to the list
}

// found is an update online whose manifest was read.
type found struct {
	Manifest
	url string
	// secures says that something since the running version fixes security problems.
	secures bool
}

var releaseRE = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]+)$`)

// line returns the major and minor version, also of a build between releases.
func line(version string) string {
	p := strings.SplitN(version, ".", 3)
	if len(p) < 3 {
		return version
	}
	return p[0] + "." + p[1]
}

// fits says whether a channel has a version, for a firewall that runs another.
func fits(channel api.UpdatesChannel, version string, security bool, running string) bool {
	r := releaseRE.FindStringSubmatch(version)
	if channel == api.UpdatesChannelNightly {
		return true
	}
	if r == nil {
		return false
	}
	switch channel {
	case api.UpdatesChannelMajor:
		return r[2] == "0" && r[3] == "0"
	case api.UpdatesChannelSecurity:
		return security && line(version) == line(running)
	}
	return true
}

// choose returns the latest version that the channel has, and a later one with
// security fixes that the channel leaves out. A fix that was also made for the
// line of the channel is older than that and not worth telling.
func choose(l []offer, channel api.UpdatesChannel, running string) (best, held *offer) {
	for i := range l {
		x := &l[i]
		if x.Architecture != runtime.GOARCH || !versionRE.MatchString(x.Version) || !newer(x.Version, running) {
			continue
		}
		if fits(channel, x.Version, x.Security, running) && (best == nil || newer(x.Version, best.Version)) {
			best = x
		}
	}
	for i := range l {
		x := &l[i]
		if x.Architecture != runtime.GOARCH || !x.Security || !releaseRE.MatchString(x.Version) || !newer(x.Version, running) {
			continue
		}
		if best != nil && (!newer(x.Version, best.Version) || !x.Built.After(best.Built)) {
			continue
		}
		if held == nil || newer(x.Version, held.Version) {
			held = x
		}
	}
	return best, held
}

// look asks what is online for a channel. Either result can be missing.
func (m *Manager) look(ctx context.Context, address string, channel api.UpdatesChannel, running string) (best, held *found, err error) {
	keys, err := m.keys()
	if err != nil {
		return nil, nil, err
	}
	a, err := m.get(ctx, address)
	if err != nil {
		return nil, nil, err
	}
	defer a.Body.Close()
	r := bufio.NewReader(a.Body)
	if first, err := r.Peek(1); err != nil {
		return nil, nil, errors.New("the server sent nothing")
	} else if first[0] != '{' {
		// The update itself, without a list.
		x, err := ReadManifest(r, keys)
		if err != nil {
			return nil, nil, err
		}
		f := &found{Manifest: x, url: address, secures: x.Security()}
		switch {
		case fits(channel, x.Version, x.Security(), running):
			return f, nil, nil
		case x.Security():
			return nil, f, nil
		}
		return nil, nil, nil
	}
	var list struct {
		Versions []offer `json:"versions"`
	}
	if err := json.NewDecoder(io.LimitReader(r, maxList)).Decode(&list); err != nil {
		return nil, nil, errors.New("the list of versions is damaged")
	}
	base, err := url.Parse(address)
	if err != nil {
		return nil, nil, err
	}
	read := func(o *offer) (*found, error) {
		if o == nil {
			return nil, nil
		}
		u, err := base.Parse(o.URL)
		if err != nil {
			return nil, err
		}
		a, err := m.get(ctx, u.String())
		if err != nil {
			return nil, fmt.Errorf("version %s: %w", o.Version, err)
		}
		defer a.Body.Close()
		x, err := ReadManifest(a.Body, keys)
		if err != nil {
			return nil, fmt.Errorf("version %s: %w", o.Version, err)
		}
		if x.Version != o.Version || x.Security() != o.Security {
			return nil, fmt.Errorf("the list of versions says something else about version %s than the update itself", o.Version)
		}
		f := &found{Manifest: x, url: u.String()}
		for _, y := range list.Versions {
			f.secures = f.secures || y.Security && releaseRE.MatchString(y.Version) && newer(y.Version, running) && !newer(y.Version, x.Version)
		}
		return f, nil
	}
	b, h := choose(list.Versions, channel, running)
	if best, err = read(b); err != nil {
		return nil, nil, err
	}
	if held, err = read(h); err != nil {
		slog.Warn("a version outside of the channel is not readable", "error", err)
	}
	return best, held, nil
}
