package model

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// guest-templates.json has the designs that the page for guests can start from. The
// editor in the web interface reads the same file.
//
//go:embed guest-templates.json
var guestTemplates []byte

var templates = func() map[api.GuestPageTemplate]api.GuestPage {
	var out map[api.GuestPageTemplate]api.GuestPage
	if err := json.Unmarshal(guestTemplates, &out); err != nil {
		panic(err)
	}
	return out
}()

// GuestLogo is the image of a block that names none.
const GuestLogo = "kuvryn-guard.webp"

// The name has a hash of the file, so what a configuration names never changes.
var guestImageRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}-[0-9a-f]{12}\.(png|jpg|webp)$`)

// GuestImageName reports whether name can be one of an uploaded image.
func GuestImageName(name string) bool { return guestImageRE.MatchString(name) }

var colorRE = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// Color reports whether s is a colour such as #0b1220.
func Color(s string) bool { return colorRE.MatchString(s) }

// guestForms are the blocks for the methods to get in, in their usual order.
var guestForms = []struct {
	Type   api.GuestBlockType
	Method api.GuestAccessMethods
}{
	{api.GuestBlockTypeVoucher, api.GuestAccessMethodsVoucher},
	{api.GuestBlockTypeUser, api.GuestAccessMethodsUser},
	{api.GuestBlockTypeAccept, api.GuestAccessMethodsTerms},
}

// GuestMethod returns the method that a block is the form of.
func GuestMethod(t api.GuestBlockType) (api.GuestAccessMethods, bool) {
	for _, f := range guestForms {
		if f.Type == t {
			return f.Method, true
		}
	}
	return "", false
}

// GuestPage returns the design of the page, with the template filled in. Whatever
// somebody designs, guests can always get in: the forms of all chosen methods and the
// terms are in it.
func GuestPage(g api.GuestAccess) api.GuestPage {
	var own api.GuestPage
	if g.Page != nil {
		own = *g.Page
	}
	p := templates[api.GuestPageTemplateKuvrynGuard]
	if t := own.Template; t != nil && t.Valid() {
		p = templates[*t]
	}
	to, from := reflect.ValueOf(&p).Elem(), reflect.ValueOf(own)
	for i := range from.NumField() {
		if f := from.Field(i); !f.IsNil() && (to.Type().Field(i).Name != "Blocks" || f.Elem().Len() > 0) {
			to.Field(i).Set(f)
		}
	}
	blocks := slices.DeleteFunc(slices.Clone(List(p.Blocks)), func(b api.GuestBlock) bool {
		m, form := GuestMethod(b.Type)
		return form && !slices.Contains(List(g.Methods), m)
	})
	has := func(t api.GuestBlockType) bool {
		return slices.ContainsFunc(blocks, func(b api.GuestBlock) bool { return b.Type == t })
	}
	for _, f := range guestForms {
		if slices.Contains(List(g.Methods), f.Method) && !has(f.Type) {
			blocks = append(blocks, api.GuestBlock{Name: freeBlock(blocks, string(f.Type)), Type: f.Type})
		}
	}
	if len(List(g.Terms)) > 0 && !has(api.GuestBlockTypeTerms) {
		// People have to see what they accept.
		at := slices.IndexFunc(blocks, func(b api.GuestBlock) bool { _, form := GuestMethod(b.Type); return form })
		blocks = slices.Insert(blocks, max(at, 0), api.GuestBlock{Name: freeBlock(blocks, "terms"), Type: api.GuestBlockTypeTerms})
	}
	p.Blocks = &blocks
	return p
}

// freeBlock is name, or name with a number when a block has that already.
func freeBlock(blocks []api.GuestBlock, name string) string {
	for n, try := 2, name; ; n++ {
		if !slices.ContainsFunc(blocks, func(b api.GuestBlock) bool { return b.Name == try }) {
			return try
		}
		try = fmt.Sprintf("%s-%d", name, n)
	}
}

// KeptGuestImages lists the uploaded images that the page shows here or, as part of a
// shared configuration, on other firewalls.
func KeptGuestImages(c Config) []string {
	out := GuestImages(c)
	for _, s := range SharedConfigs(c) {
		if s.Config != nil {
			out = append(out, GuestImages(*s.Config)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// GuestImages lists the uploaded images that the page shows.
func GuestImages(c Config) []string {
	g, _ := Guests(c)
	p := GuestPage(g)
	out := []string{Str(p.BackgroundImage)}
	for _, b := range *p.Blocks {
		out = append(out, Str(b.Image))
	}
	slices.Sort(out)
	return slices.DeleteFunc(slices.Compact(out), func(n string) bool { return !GuestImageName(n) })
}

const (
	maxBlocks    = 40
	maxBlockText = 4000
)

func (v *checker) guestPage(g api.GuestPage) {
	p := func(f ...string) []string { return append(at("guestAccess", "page"), f...) }
	if t := g.Template; t != nil && !t.Valid() {
		v.add(p("template"), "%q is not a template. Use kuvryn-guard, minimal, hospitality or event", *t)
	}
	if f := g.Font; f != nil && !f.Valid() {
		v.add(p("font"), "%q is not a typeface. Use sans, serif, rounded or mono", *f)
	}
	color := func(path []string, s *string) {
		if Str(s) != "" && !Color(*s) {
			v.add(path, "%q is not a color. Use six hexadecimal digits, such as #0b1220", *s)
		}
	}
	between := func(path []string, n *int, least, most int) {
		if n != nil && (*n < least || *n > most) {
			v.add(path, "Use %d to %d", least, most)
		}
	}
	image := func(path []string, s *string) {
		if Str(s) != "" && !GuestImageName(*s) {
			v.add(path, "%q is not the name of an uploaded image. See: show portal-images", *s)
		}
	}
	color(p("background"), g.Background)
	color(p("backgroundEnd"), g.BackgroundEnd)
	color(p("cardColor"), g.CardColor)
	color(p("textColor"), g.TextColor)
	color(p("buttonColor"), g.ButtonColor)
	image(p("backgroundImage"), g.BackgroundImage)
	between(p("cardOpacity"), g.CardOpacity, 0, 100)
	between(p("cardWidth"), g.CardWidth, 320, 960)
	between(p("corners"), g.Corners, 0, 32)
	blocks := List(g.Blocks)
	if len(blocks) > maxBlocks {
		v.add(p("blocks"), "Use up to %d components", maxBlocks)
	}
	once, names := map[api.GuestBlockType]bool{}, map[string]bool{}
	for _, b := range blocks {
		if !nameRE.MatchString(b.Name) {
			v.add(p("blocks", b.Name), "%q is not a valid name. %s", b.Name, nameRule)
		}
		if names[b.Name] {
			v.add(p("blocks", b.Name), "%q is used twice", b.Name)
		}
		names[b.Name] = true
		at := func(f string) []string { return p("blocks", b.Name, f) }
		_, form := GuestMethod(b.Type)
		switch {
		case !b.Type.Valid():
			v.add(at("type"), "%q is not a component. Use image, heading, text, terms, voucher, user, accept, link, divider or space", b.Type)
		case form || b.Type == api.GuestBlockTypeTerms:
			if once[b.Type] {
				v.add(at("type"), "The page can have only one component of the type %s", b.Type)
			}
			once[b.Type] = true
			if b.Shown != nil {
				v.add(at("shown"), "Forms and terms are always shown before signing in. Leave this empty")
			}
		}
		if len(strings.Join(List(b.Text), "")) > maxBlockText || len(List(b.Text)) > 100 {
			v.add(at("text"), "This is too long. Use up to %d characters", maxBlockText)
		}
		for f, s := range map[string]*string{"button": b.Button, "passwordLabel": b.PasswordLabel} {
			if len(Str(s)) > 100 {
				v.add(at(f), "This is too long. Use up to 100 characters")
			}
		}
		color(at("color"), b.Color)
		image(at("image"), b.Image)
		between(at("height"), b.Height, 8, 400)
		if w := b.Width; w != nil && !GuestWidth(*w) {
			v.add(at("width"), "Use 3, 4, 6, 8, 9 or 12 twelfths of the card")
		}
		if b.Align != nil && !b.Align.Valid() {
			v.add(at("align"), "%q is not an alignment. Use left, center or right", *b.Align)
		}
		if b.Size != nil && !b.Size.Valid() {
			v.add(at("size"), "%q is not a size. Use small, medium or large", *b.Size)
		}
		if b.Shown != nil && !b.Shown.Valid() {
			v.add(at("shown"), "Use before or after, or leave it empty for both")
		}
		if b.Type == api.GuestBlockTypeLink && !WebAddress(Str(b.Url)) {
			v.add(at("url"), "%q is not a web address, such as https://example.com", Str(b.Url))
		}
	}
}

// GuestWidth reports whether a block can have n twelfths of the card.
func GuestWidth(n int) bool { return slices.Contains([]int{3, 4, 6, 8, 9, 12}, n) }

// WebAddress reports whether s is the address of a website.
func WebAddress(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil
}
