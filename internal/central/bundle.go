package central

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/peer"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// format changes when older software would misunderstand a bundle.
const format = 1

const signedAs = "ngfw central bundle\n"

// nextSignedAs is the same from a server with the next name of the product.
const nextSignedAs = "kuvryn-guard central bundle\n"

// Bundle is what a server wants on one firewall.
type Bundle struct {
	Format   int       `json:"format"`
	Firewall string    `json:"firewall"`
	Issued   time.Time `json:"issued"`
	Version  int       `json:"version"` // of the configuration of the server
	Shared   []string  `json:"shared"`  // names, for people
	Enforced conf.Tree `json:"enforced"`
	Defaults conf.Tree `json:"defaults"`
	// The uuids of the entries, by place. They are apart, because software from
	// before them refuses a part that it does not know.
	EnforcedIDs map[string]string `json:"enforcedIds,omitempty"`
	DefaultIDs  map[string]string `json:"defaultIds,omitempty"`
}

// Signed is a bundle with the signature of the server.
type Signed struct {
	Payload   []byte            `json:"payload"`
	Key       ed25519.PublicKey `json:"key"`
	Signature []byte            `json:"signature"`
}

// build puts together what the shared configurations in c say about firewall.
func build(c model.Config, version int, firewall string) (Bundle, error) {
	b := Bundle{Format: format, Firewall: firewall, Version: version, Shared: []string{}, Enforced: conf.Tree{}, Defaults: conf.Tree{}}
	// Backwards, because what is mixed in last comes first and wins.
	for _, s := range slices.Backward(model.SharedConfigs(c)) {
		if model.Bool(s.Disabled) || !model.Bool(s.All) && !slices.Contains(model.List(s.Firewalls), firewall) {
			continue
		}
		b.Shared = append([]string{s.Name}, b.Shared...)
		if s.Config == nil {
			continue
		}
		t, err := conf.ToTree(*s.Config)
		if err != nil {
			return b, err
		}
		into := b.Enforced
		if s.OnConflict != nil && *s.OnConflict == api.SharedConfigOnConflictLocal {
			into = b.Defaults
		}
		mix(shareable, into, t, true, nil, new([]Placed))
	}
	// The address plan is the same everywhere, so that nobody uses the addresses
	// of another site, and names mean the same.
	if len(model.List(c.Subnets)) > 0 {
		t, err := conf.ToTree(model.Config{Subnets: c.Subnets, Allocations: c.Allocations})
		if err != nil {
			return b, err
		}
		mix(shareable, b.Enforced, conf.Tree{"subnets": t["subnets"], "allocations": t["allocations"]}, true, nil, new([]Placed))
		b.Shared = append(b.Shared, "IPAM")
	}
	b.Enforced, b.Defaults = only(b.Enforced), only(b.Defaults)
	b.EnforcedIDs, b.DefaultIDs = schema.TakeIDs(shareable, b.Enforced), schema.TakeIDs(shareable, b.Defaults)
	return b, nil
}

// digest is the same for bundles that ask for the same.
func (b Bundle) digest() string {
	j, err := json.Marshal([]any{b.Format, b.Shared, b.Enforced, b.Defaults})
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(j)
	return hex.EncodeToString(h[:])
}

// ids is the same for bundles whose entries have the same uuids.
func (b Bundle) ids() string {
	all := map[string]string{} // not nil, which would differ after the bundle was sent
	for k, v := range b.EnforcedIDs {
		all["enforced "+k] = v
	}
	for k, v := range b.DefaultIDs {
		all["default "+k] = v
	}
	j, err := json.Marshal(all)
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(j)
	return hex.EncodeToString(h[:])
}

// whole is the same for bundles that do the same here. It is not for the other side,
// which can have software from before entries had a uuid.
func (b Bundle) whole() string { return b.digest() + b.ids() }

func (b Bundle) sign(key ed25519.PrivateKey) (Signed, error) {
	p, err := json.Marshal(b)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Payload: p, Key: key.Public().(ed25519.PublicKey), Signature: ed25519.Sign(key, slices.Concat([]byte(signedAs), p))}, nil
}

// open checks that the server with this fingerprint made s for firewall.
func (s Signed) open(server, firewall string) (Bundle, error) {
	var b Bundle
	if len(s.Key) != ed25519.PublicKeySize || peer.Fingerprint(s.Key) != server ||
		!ed25519.Verify(s.Key, slices.Concat([]byte(signedAs), s.Payload), s.Signature) && !ed25519.Verify(s.Key, slices.Concat([]byte(nextSignedAs), s.Payload), s.Signature) {
		return b, errors.New("the signature is not from the server")
	}
	if err := json.NewDecoder(bytes.NewReader(s.Payload)).Decode(&b); err != nil {
		return b, err
	}
	if b.Firewall != firewall {
		return b, fmt.Errorf("this is for the firewall %q", b.Firewall)
	}
	return b, b.known()
}

// known refuses what this software would only partly understand.
func (b Bundle) known() error {
	if b.Format != format {
		return errors.New("the server has other software. Update this firewall")
	}
	for _, t := range []conf.Tree{b.Enforced, b.Defaults} {
		if u := unknown(shareable, t); u != "" {
			return fmt.Errorf("this software does not know the setting %q. Update this firewall", u)
		}
	}
	return nil
}

// put mixes the bundle into c, from which placed is taken first.
func (b Bundle) put(c model.Config, placed []Placed) (model.Config, []Placed, error) {
	var err error
	if b.Enforced, b.Defaults, err = modern(b.Enforced, b.Defaults); err != nil {
		return c, nil, err
	}
	// An entry that the server gave another name is still the same one here.
	if b.Enforced, err = identified(b.Enforced, b.EnforcedIDs); err != nil {
		return c, nil, err
	}
	if b.Defaults, err = identified(b.Defaults, b.DefaultIDs); err != nil {
		return c, nil, err
	}
	with := func(given []model.Renamed) (model.Config, []Placed, error) {
		t, err := conf.ToTree(c)
		if err != nil {
			return c, nil, err
		}
		take(t, placed)
		model.Follow(c, t, given)
		var now []Placed
		mix(shareable, t, b.Enforced, true, nil, &now)
		mix(shareable, t, b.Defaults, false, nil, &now)
		tidy(shareable, t)
		out, err := conf.FromTree(t)
		model.Modernize(&out)
		return out, now, err
	}
	out, now, err := with(nil)
	if err != nil {
		return out, now, err
	}
	// What this firewall has itself goes on naming the same entries, even if the server
	// gave their old names to others.
	if given := model.Renames(c, out); len(given) > 0 {
		return with(given)
	}
	return out, now, nil
}

// identified returns a copy of t with the uuids of its entries.
func identified(t conf.Tree, ids map[string]string) (conf.Tree, error) {
	b, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	out := conf.Tree{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	schema.GiveIDs(shareable, out, ids)
	model.IdentifyTree(shareable, out)
	return out, nil
}

// broken lists where c does not have what the server insists on.
func (b Bundle) broken(c model.Config, placed []Placed) ([]api.Change, error) {
	b.Defaults = nil
	placed = slices.DeleteFunc(slices.Clone(placed), func(p Placed) bool { return !p.Enforced })
	want, _, err := b.put(c, placed)
	return model.Diff(c, want), err
}

// touchesAccess reports whether the bundle says who may do what.
func (b Bundle) touchesAccess() bool {
	for _, t := range []conf.Tree{b.Enforced, b.Defaults} {
		for _, name := range model.AccessParts {
			if t[name] != nil {
				return true
			}
		}
		if r, ok := t["radius"].(conf.Tree); ok && slices.ContainsFunc(model.RadiusAccess, func(name string) bool { return r[name] != nil }) {
			return true
		}
	}
	return false
}
