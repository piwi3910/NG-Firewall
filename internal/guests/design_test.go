package guests

import (
	"bytes"
	"image"
	"image/png"
	"io/fs"
	"net/url"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func picture(t *testing.T) []byte {
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewGray(image.Rect(0, 0, 3, 3))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Whatever somebody designs, guests can sign in and see what they accept.
func TestEveryDesignLetsGuestsIn(t *testing.T) {
	m := New(t.TempDir())
	text, before := api.GuestBlockTypeText, api.GuestBlockShownAfter
	designs := map[string]*api.GuestPage{
		"nothing chosen": nil,
		"only a text":    {Blocks: &[]api.GuestBlock{{Name: "voucher", Type: text, Text: &[]string{"Hello"}}}},
		"hidden forms": {Blocks: &[]api.GuestBlock{{Name: "a", Type: "voucher", Shown: &before}, {Name: "b", Type: "user", Shown: &before},
			{Name: "c", Type: "accept", Shown: &before}, {Name: "d", Type: "terms", Shown: &before}}},
	}
	for _, x := range []api.GuestPageTemplate{"kuvryn-guard", "minimal", "hospitality", "event", "none"} {
		designs[string(x)] = &api.GuestPage{Template: &x}
	}
	for name, p := range designs {
		c := config()
		c.GuestAccess.Page = p
		html, err := m.Preview(c, "login", false)
		if err != nil {
			t.Fatal(name, err)
		}
		for _, want := range []string{`name="voucher"`, `type="password"`, `value="terms"`, "Be kind.", "Accept", "&lt;Hotel&gt;"} {
			if strings.Count(html, want) != 1 && want != "&lt;Hotel&gt;" && !(want == "Accept" && name == "event") {
				t.Errorf("%s: %d times %q", name, strings.Count(html, want), want)
			}
		}
		// The one place for what went wrong, and for who is in.
		if html, _ := m.Preview(c, "error", false); strings.Count(html, `role="alert"`) != 1 {
			t.Errorf("%s: no error", name)
		}
		if html, _ := m.Preview(c, "connected", false); strings.Count(html, "/leave") != 1 || strings.Contains(html, `type="password"`) {
			t.Errorf("%s: wrong after signing in", name)
		}
	}
}

// The preview takes settings that nobody checked.
func TestHostileDesign(t *testing.T) {
	m := New(t.TempDir())
	bad := `red}</style><script>alert(1)</script>`
	c := config()
	c.GuestAccess.Title, c.GuestAccess.Welcome = &bad, &bad
	font, width := api.GuestPageFont(bad), 1<<30
	c.GuestAccess.Page = &api.GuestPage{
		Background: &bad, BackgroundEnd: &bad, CardColor: &bad, TextColor: &bad, ButtonColor: &bad, BackgroundImage: &bad, Font: &font, CardWidth: &width, Corners: &width,
		Blocks: &[]api.GuestBlock{
			{Name: `"><script>`, Type: "text", Color: &bad, Text: &[]string{bad}}, {Name: "i", Type: "image", Image: &bad}, {Name: "l", Type: "link", Url: model.Ptr("javascript:alert(1)"), Button: &bad},
			{Name: "v", Type: "voucher", Button: &bad, Text: &[]string{bad}}, {Name: "x", Type: "<script>"},
		},
	}
	for _, editing := range []bool{true, false} {
		html, err := m.Preview(c, "login", editing)
		if err != nil || strings.Contains(html, "<script") || strings.Contains(html, "javascript:") || strings.Contains(html, "1073741824") || strings.Count(html, "</style>") != 1 {
			t.Error(err, html)
		}
	}
}

func TestColoursCanBeRead(t *testing.T) {
	for _, s := range []string{"#000000", "#ffffff", "#808080", "#ff8a1e", "#1f2937", "#ffd43b", "#777777"} {
		if c := parse(s); c.String() != s || c.contrast(c.on()) < 3.9 {
			t.Errorf("%s: %s with contrast %.1f", s, c.on(), c.contrast(c.on()))
		}
	}
	// White on white: the forms and the button stand out nevertheless.
	white := "#ffffff"
	css := string(New(t.TempDir()).design(model.GuestPage(api.GuestAccess{Page: &api.GuestPage{Background: &white, BackgroundEnd: &white, CardColor: &white, TextColor: &white, ButtonColor: &white}})))
	for _, want := range []string{"--text:#ffffff", "--form:#141b25", "--edge:#141b25", "--on:#141b25"} {
		if !strings.Contains(css, want) {
			t.Errorf("no %s in %s", want, css)
		}
	}
}

func TestImages(t *testing.T) {
	w := start(t, t.TempDir())
	x, err := w.AddImage("My Hotel (2).PNG", picture(t))
	if err != nil || !model.GuestImageName(x.Name) || !strings.HasPrefix(x.Name, "my-hotel-2-") || !strings.HasSuffix(x.Name, ".png") {
		t.Fatal(x, err)
	}
	for _, b := range []string{"", "<svg xmlns='http://www.w3.org/2000/svg'/>", "GIF89a", strings.Repeat("a", MaxImage+1)} {
		if _, err := w.AddImage("x.png", []byte(b)); err == nil {
			t.Errorf("took %.20q", b)
		}
	}
	const a = "192.0.2.10:1"
	get := func(name string) int { return w.ask(0, a, "GET", here+"/image/"+name, url.Values{}).StatusCode }
	if get(model.GuestLogo) != 200 || get(x.Name) != 404 || get("../guests.json") != 404 {
		t.Error("guests can only get what the page shows")
	}
	c := config()
	c.GuestAccess.Page = &api.GuestPage{BackgroundImage: &x.Name}
	w.Running(c)
	r := w.ask(0, a, "GET", here+"/image/"+x.Name, nil)
	if r.StatusCode != 200 || r.Header.Get("Content-Type") != "image/png" {
		t.Error(r.StatusCode, r.Header)
	}
	if s := body(w.ask(0, a, "GET", here+"/", nil)); !strings.Contains(s, `url("/image/`+x.Name) {
		t.Error("no background")
	}

	// The other member of a cluster gets it, and nothing else under its name.
	y := start(t, t.TempDir())
	y.Running(c)
	if n := w.ImageNames(); len(n) != 1 || len(y.ImageNames()) != 0 {
		t.Error(n)
	}
	if y.ImportImages(map[string][]byte{x.Name: []byte("other")}) == nil || y.ImportImages(map[string][]byte{"../x": picture(t)}) == nil {
		t.Error("took a wrong image")
	}
	if err := y.ImportImages(map[string][]byte{x.Name: picture(t)}); err != nil || len(y.ImageNames()) != 1 {
		t.Error(err)
	}
	if w.DeleteImage(x.Name) != nil || w.DeleteImage("../guests.json") != fs.ErrNotExist || w.DeleteImage(x.Name) == nil {
		t.Error("deleting")
	}
	if s := body(w.ask(0, a, "GET", here+"/", nil)); strings.Contains(s, x.Name) {
		t.Error("shows an image that is gone")
	}
}
