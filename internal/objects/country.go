package objects

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/feeds"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// All country objects share one file, which stays on disk in packed form. It
// has the whole world, so it is read only for the countries that are needed.

// countriesAge is how old the file gets. Its maker publishes one a month.
const countriesAge = 7 * 24 * time.Hour

func (m *Manager) countriesFile() string {
	return filepath.Join(filepath.Dir(m.path), "countries.csv.gz")
}

func countryCodes(a api.Address) []string {
	var out []string
	for _, x := range model.List(a.Countries) {
		out = append(out, string(x))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// within reads the networks used in the countries of a.
func (m *Manager) within(ctx context.Context, a api.Address) ([]ipset.Range, error) {
	m.countries.Lock()
	defer m.countries.Unlock()
	i, err := os.Stat(m.countriesFile())
	if err != nil || time.Since(i.ModTime()) > countriesAge {
		if e := m.downloadCountries(ctx); e != nil {
			if err != nil {
				return nil, e
			}
			slog.Warn("cannot update the addresses of countries, using the ones from before", "error", e)
		}
	}
	return readCountries(m.countriesFile(), countryCodes(a))
}

func readCountries(path string, codes []string) ([]ipset.Range, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("the addresses of countries are unreadable: %w", err)
	}
	return feeds.ReadCountries(z, codes)
}

func (m *Manager) downloadCountries(ctx context.Context) error {
	var last error
	for _, url := range feeds.CountryURLs(time.Now()) {
		if last = m.downloadCountry(ctx, url); last == nil {
			return nil
		}
	}
	return last
}

// downloadCountry keeps the file only if all of it can be read.
func (m *Manager) downloadCountry(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed: %s", resp.Status)
	}
	f, err := os.CreateTemp(filepath.Dir(m.path), "countries-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(resp.Body, feeds.MaxCountryBytes+1))
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	if n > feeds.MaxCountryBytes {
		return errors.New("the file with the addresses of countries is too large")
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if _, err := readCountries(f.Name(), nil); err != nil {
		return err
	}
	return os.Rename(f.Name(), m.countriesFile())
}

// Lookup reads the countries of all addresses. It downloads the file when it is
// missing or old.
func (m *Manager) Lookup(ctx context.Context) (*feeds.Lookup, error) {
	m.countries.Lock()
	defer m.countries.Unlock()
	if i, err := os.Stat(m.countriesFile()); err != nil || time.Since(i.ModTime()) > countriesAge {
		if e := m.downloadCountries(ctx); e != nil && err != nil {
			return nil, e
		}
	}
	f, err := os.Open(m.countriesFile())
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	return feeds.ReadLookup(z)
}
