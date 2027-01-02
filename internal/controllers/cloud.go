package controllers

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// What the services in the cloud have in common.

// signIn fetches tokens. Only certificates that are valid count here.
var signIn = &http.Client{Timeout: callTime, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// token exchanges the client ID and secret of an application for a token, and
// sends that along from now on.
func (c *caller) token(ctx context.Context, at string, x api.Controller) error {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {model.Str(x.ClientId)}, "client_secret": {model.Str(x.Key)}}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, at, strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("the address of the controller is not valid")
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("User-Agent", c.header.Get("User-Agent"))
	resp, err := signIn.Do(r)
	if err != nil {
		return unreachable(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 4 {
		return errors.New("the service refused the client ID or the client secret")
	}
	var out struct {
		Token string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil || out.Token == "" {
		return fmt.Errorf("the service gave no token, but answered %d", resp.StatusCode)
	}
	c.header.Set("Authorization", "Bearer "+out.Token)
	return nil
}

// byHand reminds of the VLANs that nobody can look up there.
func byHand(w Want) []Finding {
	var names []string
	for _, n := range w.Networks {
		if n.VLAN > 0 {
			names = append(names, fmt.Sprintf("%d (%s)", n.VLAN, n.Name))
		}
	}
	if len(names) == 0 {
		return nil
	}
	return []Finding{{ID: "vlans", Title: "VLANs of this firewall", Now: "This firewall can't see which VLANs the switches have",
		Wanted: "Check there that they carry " + strings.Join(names, ", "), Why: "Switch ports and Wi-Fi networks can only use a VLAN that the switches know"}}
}

// vlanIn tells whether a list such as 1,10-20 has a VLAN.
func vlanIn(list string, vlan int) bool {
	for _, s := range strings.Split(list, ",") {
		s = strings.TrimSpace(s)
		if strings.EqualFold(s, "all") {
			return true
		}
		var a, b int
		if n, _ := fmt.Sscanf(s, "%d-%d", &a, &b); n == 1 {
			b = a
		} else if n != 2 {
			continue
		}
		if a <= vlan && vlan <= b {
			return true
		}
	}
	return false
}

// addVLANs sets the network without a number and the VLANs in use.
func (f *Facts) addVLANs(used ...int) {
	f.Networks = []Network{{Name: "untagged"}}
	for _, v := range used {
		if v > 1 && !slices.ContainsFunc(f.Networks, func(n Network) bool { return n.VLAN == v }) {
			f.Networks = append(f.Networks, Network{ID: fmt.Sprint(v), Name: fmt.Sprintf("VLAN %d", v), VLAN: v})
		}
	}
	slices.SortStableFunc(f.Networks, func(a, b Network) int { return cmp.Compare(a.VLAN, b.VLAN) })
}

// pick chooses an entry by its name, or the first one.
func pick[T any](all []T, name string, of func(T) string) (T, error) {
	var none T
	i := 0
	if name != "" {
		i = slices.IndexFunc(all, func(x T) bool { return strings.EqualFold(of(x), name) })
	}
	if i < 0 {
		return none, fmt.Errorf("there is no site %q", name)
	}
	if len(all) == 0 {
		return none, errors.New("this key does not see any site")
	}
	return all[i], nil
}
