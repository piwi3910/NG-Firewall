// Package registry asks the makers of container images whether there is a newer
// one. It downloads no image.
package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	hub = "docker.io"
	// maxPages limits how many pages of tags are read.
	maxPages = 20
	maxBody  = 8 << 20
)

// accepted are the kinds of descriptions, first those for several processors.
var accepted = strings.Join([]string{
	"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json",
}, ", ")

// Image is a name such as docker.io/library/nginx:1.29@sha256:...
type Image struct{ Host, Repository, Tag, Digest string }

// Parse reads the name of an image as containerd does.
func Parse(s string) (Image, error) {
	var i Image
	s, i.Digest, _ = strings.Cut(s, "@")
	if at := strings.LastIndex(s, ":"); at > strings.LastIndex(s, "/") {
		s, i.Tag = s[:at], s[at+1:]
	}
	first, rest, more := strings.Cut(s, "/")
	switch {
	case more && (strings.ContainsAny(first, ".:") || first == "localhost"):
		i.Host, i.Repository = first, rest
	case more:
		i.Host, i.Repository = hub, s
	default:
		i.Host, i.Repository = hub, "library/"+s
	}
	if i.Host == hub && !strings.Contains(i.Repository, "/") {
		i.Repository = "library/" + i.Repository
	}
	if i.Tag == "" && i.Digest == "" {
		i.Tag = "latest"
	}
	if i.Repository == "" {
		return i, errors.New("this is not the name of an image")
	}
	return i, nil
}

func (i Image) String() string {
	s := i.Host + "/" + i.Repository
	if i.Tag != "" {
		s += ":" + i.Tag
	}
	if i.Digest != "" {
		s += "@" + i.Digest
	}
	return s
}

var (
	numberRE = regexp.MustCompile(`\d+`)
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func numbers(tag string) []int {
	var out []int
	for _, s := range numberRE.FindAllString(tag, -1) {
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// Newest returns the newest of tags that looks like tag and has the same first
// number, because a later one often needs changes by hand. Such as 1.30 for 1.29,
// but not 2.0 or 1.30-alpine. fits limits them further, if it is not nil.
func Newest(tag string, tags []string, fits func(string) bool) string {
	have, shape := numbers(tag), numberRE.ReplaceAllString(tag, "0")
	if len(have) < 2 {
		return tag
	}
	best := have
	for _, t := range tags {
		n := numbers(t)
		if len(n) != len(have) || n[0] != have[0] || numberRE.ReplaceAllString(t, "0") != shape || fits != nil && !fits(t) {
			continue
		}
		if slices.Compare(n, best) > 0 {
			tag, best = t, n
		}
	}
	return tag
}

// Client asks registries, without signing in.
type Client struct {
	HTTP *http.Client
	// Scheme is https, except in tests.
	Scheme string
}

// New creates a client.
func New() *Client { return &Client{HTTP: &http.Client{Timeout: 30 * time.Second}, Scheme: "https"} }

// Newer returns the newest image like i, with its digest.
func (c *Client) Newer(ctx context.Context, i Image, fits func(string) bool) (Image, error) {
	r := &repository{c: c, i: i}
	if len(numbers(i.Tag)) > 1 {
		tags, err := r.tags(ctx)
		if err != nil {
			return i, err
		}
		i.Tag = Newest(i.Tag, tags, fits)
	}
	var err error
	i.Digest, err = r.digest(ctx, i.Tag)
	return i, err
}

type repository struct {
	c     *Client
	i     Image
	token string
}

func (r *repository) digest(ctx context.Context, tag string) (string, error) {
	a, err := r.ask(ctx, http.MethodHead, r.address("/manifests/"+tag))
	if err != nil {
		return "", err
	}
	_ = a.Body.Close()
	d := a.Header.Get("Docker-Content-Digest")
	if !digestRE.MatchString(d) {
		return "", errors.New("the server does not say which image it has")
	}
	return d, nil
}

func (r *repository) tags(ctx context.Context) ([]string, error) {
	var all []string
	next := r.address("/tags/list?n=1000")
	for range maxPages {
		a, err := r.ask(ctx, http.MethodGet, next)
		if err != nil {
			return nil, err
		}
		var page struct {
			Tags []string `json:"tags"`
		}
		err = json.NewDecoder(io.LimitReader(a.Body, maxBody)).Decode(&page)
		_ = a.Body.Close()
		if err != nil {
			return nil, errors.New("the server sent no list of versions")
		}
		all = append(all, page.Tags...)
		// Such as </v2/library/nginx/tags/list?last=1.9&n=1000>; rel="next"
		link, _, ok := strings.Cut(strings.TrimPrefix(a.Header.Get("Link"), "<"), ">")
		if !ok {
			break
		}
		u, err := a.Request.URL.Parse(link)
		if err != nil || u.Host != a.Request.URL.Host {
			break
		}
		next = u.String()
	}
	return all, nil
}

func (r *repository) address(path string) string {
	host := r.i.Host
	if host == hub {
		host = "registry-1.docker.io"
	}
	return r.c.Scheme + "://" + host + "/v2/" + r.i.Repository + path
}

func (r *repository) ask(ctx context.Context, method, address string) (*http.Response, error) {
	for try := 0; ; try++ {
		q, err := http.NewRequestWithContext(ctx, method, address, nil)
		if err != nil {
			return nil, err
		}
		q.Header.Set("Accept", accepted)
		if r.token != "" {
			q.Header.Set("Authorization", "Bearer "+r.token)
		}
		a, err := r.c.HTTP.Do(q)
		if err != nil {
			var where *url.Error
			if errors.As(err, &where) {
				err = where.Err
			}
			return nil, fmt.Errorf("%s does not answer: %w", r.i.Host, err)
		}
		if a.StatusCode == http.StatusOK {
			return a, nil
		}
		_ = a.Body.Close()
		switch {
		case a.StatusCode == http.StatusUnauthorized && try == 0:
			if err := r.signIn(ctx, a.Header.Get("WWW-Authenticate")); err != nil {
				return nil, err
			}
			continue
		case a.StatusCode == http.StatusUnauthorized, a.StatusCode == http.StatusForbidden, a.StatusCode == http.StatusNotFound:
			return nil, fmt.Errorf("%s does not show this image to everybody", r.i.Host)
		case a.StatusCode == http.StatusTooManyRequests:
			return nil, fmt.Errorf("%s was asked too often. Try again later", r.i.Host)
		}
		return nil, fmt.Errorf("%s answered %s", r.i.Host, a.Status)
	}
}

var parameterRE = regexp.MustCompile(`(\w+)="([^"]*)"`)

// signIn gets the token that registries give to everybody.
func (r *repository) signIn(ctx context.Context, how string) error {
	p := map[string]string{}
	for _, x := range parameterRE.FindAllStringSubmatch(how, -1) {
		p[x[1]] = x[2]
	}
	u, err := url.Parse(p["realm"])
	if err != nil || !strings.HasPrefix(strings.ToLower(how), "bearer ") || u.Scheme != r.c.Scheme || u.Host == "" {
		return fmt.Errorf("%s does not show this image to everybody", r.i.Host)
	}
	u.RawQuery = url.Values{"service": {p["service"]}, "scope": {"repository:" + r.i.Repository + ":pull"}}.Encode()
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	a, err := r.c.HTTP.Do(q)
	if err != nil {
		return err
	}
	defer a.Body.Close()
	var t struct {
		Token  string `json:"token"`
		Access string `json:"access_token"`
	}
	if a.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(a.Body, maxBody)).Decode(&t) != nil || t.Token+t.Access == "" {
		return fmt.Errorf("%s does not show this image to everybody", r.i.Host)
	}
	if r.token = t.Token; r.token == "" {
		r.token = t.Access
	}
	return nil
}
