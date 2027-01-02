package guests

import (
	"bytes"
	"cmp"
	"fmt"
	"html/template"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "embed"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

var (
	//go:embed page.html
	pageText string
	//go:embed page.css
	pageStyle string

	pageTemplate = template.Must(template.New("page").Funcs(template.FuncMap{"style": func() template.CSS { return template.CSS(pageStyle) }}).Parse(pageText))
)

// view is what the page shows.
type view struct {
	Title       string
	Design      template.CSS
	Blocks      []block
	In          bool
	Left        string
	User        string
	Destination string
	NoAccount   bool // accounts are on, but the page has no encryption
	Error       string
	Method      api.GuestAccessMethods // that Error is about
	Name, Code  string
	NeedCode    bool
}

// block is a component of the page, with everything filled in.
type block struct {
	Name, Type, Class string
	Style             template.CSS
	Text              []string
	Label, Password   string
	Button            string
	Image, URL        string
	Empty             string // stands in for what has no contents yet, only while editing
	Status            bool   // who signed in sees here that it worked
	Error             string
}

// ---- colours ----

type color [3]float64

func parse(s string) color {
	n, _ := strconv.ParseUint(strings.TrimPrefix(s, "#"), 16, 32)
	return color{float64(n >> 16 & 255), float64(n >> 8 & 255), float64(n & 255)}
}

func (c color) String() string {
	return fmt.Sprintf("#%02x%02x%02x", int(math.Round(c[0])), int(math.Round(c[1])), int(math.Round(c[2])))
}

// mix goes the part p of the way from c to d.
func (c color) mix(d color, p float64) color {
	for i := range c {
		c[i] += (d[i] - c[i]) * p
	}
	return c
}

// contrast is the one of WCAG, from 1 to 21.
func (c color) contrast(d color) float64 {
	light := func(c color) float64 {
		var l float64
		for i, part := range []float64{.2126, .7152, .0722} {
			if x := c[i] / 255; x <= .04045 {
				l += part * x / 12.92
			} else {
				l += part * math.Pow((x+.055)/1.055, 2.4)
			}
		}
		return l + .05
	}
	a, b := light(c), light(d)
	return max(a, b) / min(a, b)
}

var (
	dark  = parse("#141b25")
	light = parse("#f5f7fa")
)

// on is the colour for text that can be read on c.
func (c color) on() color {
	if c.contrast(light) >= c.contrast(dark) {
		return light
	}
	return dark
}

var fonts = map[api.GuestPageFont]string{
	api.GuestPageFontSans:    `system-ui,-apple-system,"Segoe UI",Roboto,sans-serif`,
	api.GuestPageFontSerif:   `ui-serif,"Iowan Old Style",Georgia,"Times New Roman",serif`,
	api.GuestPageFontRounded: `ui-rounded,"SF Pro Rounded","Arial Rounded MT Bold",system-ui,Roboto,sans-serif`,
	api.GuestPageFontMono:    `ui-monospace,"SF Mono",Menlo,Consolas,"Roboto Mono",monospace`,
}

// design writes the look of p as CSS. Only numbers and checked colours get in. Inputs,
// buttons and terms can be read whatever colours somebody chooses.
func (m *Manager) design(p api.GuestPage) template.CSS {
	std := model.GuestPage(api.GuestAccess{})
	pick := func(s, other *string) color {
		if model.Color(model.Str(s)) {
			return parse(*s)
		}
		return parse(*other)
	}
	number := func(n *int, other, least, most int) int {
		if n == nil {
			return other
		}
		return min(max(*n, least), most)
	}
	bg := pick(p.Background, std.Background)
	end := bg
	if model.Color(model.Str(p.BackgroundEnd)) {
		end = parse(*p.BackgroundEnd)
	}
	card, button := pick(p.CardColor, std.CardColor), pick(p.ButtonColor, std.ButtonColor)
	opacity := number(p.CardOpacity, 100, 0, 100)
	// What text stands on, as far as it is known.
	behind := bg.mix(end, .5)
	surface := behind.mix(card, float64(opacity)/100)
	sure := surface.on()
	text := sure
	if model.Color(model.Str(p.TextColor)) {
		text = parse(*p.TextColor)
	}
	form := text
	if surface.contrast(text) < 3 {
		form = sure
	}
	input := surface.mix(light, .12)
	if sure == dark {
		input = parse("#ffffff")
	}
	edge := button
	if button.contrast(surface) < 1.5 {
		edge = sure
	}
	font := fonts[api.GuestPageFontSans]
	if p.Font != nil && fonts[*p.Font] != "" {
		font = fonts[*p.Font]
	}
	bad, badOn := parse("#fbe3e1"), parse("#8f1f1f")
	if sure == light {
		bad, badOn = parse("#4a1a1d"), parse("#ffc9c4")
	}
	scheme := "light"
	if sure == light {
		scheme = "dark"
	}
	corners := number(p.Corners, 12, 0, 32)
	var b strings.Builder
	fmt.Fprintf(&b, ":root{color-scheme:%s;--bg:%s;--end:%s;--card:rgba(%.0f,%.0f,%.0f,%.2f);--text:%s;--soft:%s;--form:%s;--formsoft:%s;--line:%s;--input:%s;--inputon:%s;--inputline:%s;--button:%s;--on:%s;--edge:%s;--bad:%s;--badon:%s;--corners:%dpx;--control:%dpx;--width:%dpx;--font:%s}",
		scheme, bg, end, card[0], card[1], card[2], float64(opacity)/100, text, surface.mix(text, .78), form, surface.mix(form, .78), surface.mix(form, .2),
		input, input.on(), input.mix(input.on(), .45), button, button.on(), edge, bad, badOn, corners, min(corners, 24)*2/3, number(p.CardWidth, 440, 320, 960), font)
	if opacity == 0 {
		b.WriteString("main{border:0;box-shadow:none}")
	} else if opacity < 100 {
		b.WriteString("main{-webkit-backdrop-filter:blur(14px);backdrop-filter:blur(14px)}")
	}
	if i := model.Str(p.BackgroundImage); m.hasImage(i) {
		fmt.Fprintf(&b, `body::before{background:var(--bg) url("/image/%s") center/cover no-repeat}`, i)
	}
	return template.CSS(b.String())
}

// ---- contents ----

// page puts together what a guest sees. v says what happened so far.
func (m *Manager) page(g api.GuestAccess, v view, editing bool) view {
	p := model.GuestPage(g)
	v.Title, v.Destination, v.Design = *g.Title, model.Str(g.Destination), m.design(p)
	told, status := false, false
	for _, b := range *p.Blocks {
		method, form := model.GuestMethod(b.Type)
		if b.Type == api.GuestBlockTypeTerms && !editing && len(model.List(g.Terms)) == 0 {
			continue
		}
		if form || b.Type == api.GuestBlockTypeTerms {
			if v.In {
				if status {
					continue
				}
				status = true // in the place of the first of them
				v.Blocks = append(v.Blocks, block{Name: b.Name, Status: true, Class: "w12"})
				continue
			}
		} else if b.Shown != nil && (*b.Shown == api.GuestBlockShownAfter) != v.In {
			continue
		}
		x := block{Name: b.Name, Type: string(b.Type), Text: filled(b.Text), Button: model.Str(b.Button)}
		x.Class, x.Style = looks(b)
		switch b.Type {
		case api.GuestBlockTypeImage:
			if x.Image = model.Str(b.Image); x.Image == "" {
				x.Image = model.GuestLogo
			} else if !m.hasImage(x.Image) {
				if !editing {
					continue
				}
				x.Image, x.Empty = "", "This image is no longer on the firewall"
			}
		case api.GuestBlockTypeHeading:
			if len(x.Text) == 0 {
				x.Text = []string{*g.Title}
			}
		case api.GuestBlockTypeText:
			if w := strings.TrimSpace(model.Str(g.Welcome)); len(x.Text) == 0 && w != "" {
				x.Text = []string{w}
			}
			if len(x.Text) == 0 {
				if !editing {
					continue
				}
				x.Empty = "Text"
			}
		case api.GuestBlockTypeTerms:
			if x.Text = model.List(g.Terms); len(x.Text) == 0 {
				x.Empty = "Terms of use"
			}
		case api.GuestBlockTypeVoucher:
			x.Label, x.Button = first(x.Text, "Voucher code"), cmp.Or(x.Button, "Connect with the code")
		case api.GuestBlockTypeUser:
			x.Label, x.Password, x.Button = first(x.Text, "Username"), cmp.Or(model.Str(b.PasswordLabel), "Password"), cmp.Or(x.Button, "Sign in")
		case api.GuestBlockTypeAccept:
			usual := "Connect"
			if len(model.List(g.Terms)) > 0 {
				usual = "Accept and connect"
			}
			x.Button = cmp.Or(x.Button, usual)
		case api.GuestBlockTypeLink:
			if x.URL = model.Str(b.Url); !model.WebAddress(x.URL) {
				if !editing {
					continue
				}
				x.URL = ""
			}
			x.Button = cmp.Or(x.Button, "Link")
		}
		if form && v.Error != "" && method == v.Method {
			x.Error, told = v.Error, true
		}
		v.Blocks = append(v.Blocks, x)
	}
	if told {
		v.Error = ""
	}
	if v.In && !status {
		v.Blocks = append(v.Blocks, block{Name: "status", Status: true, Class: "w12"})
	}
	return v
}

func filled(l *[]string) []string {
	return slices.DeleteFunc(slices.Clone(model.List(l)), func(s string) bool { return strings.TrimSpace(s) == "" })
}

func first(l []string, other string) string {
	if len(l) > 0 {
		return l[0]
	}
	return other
}

func looks(b api.GuestBlock) (class string, style template.CSS) {
	width, align, size := 12, api.GuestBlockAlignLeft, api.GuestBlockSizeMedium
	if b.Width != nil && model.GuestWidth(*b.Width) {
		width = *b.Width
	}
	if b.Type == api.GuestBlockTypeImage {
		align = api.GuestBlockAlignCenter
	}
	if b.Align != nil && b.Align.Valid() {
		align = *b.Align
	}
	if b.Size != nil && b.Size.Valid() {
		size = *b.Size
	}
	class = fmt.Sprintf("%s w%d %s %s", b.Type, width, align, size)
	var s []string
	if c := model.Str(b.Color); model.Color(c) {
		if b.Type == api.GuestBlockTypeVoucher || b.Type == api.GuestBlockTypeUser || b.Type == api.GuestBlockTypeAccept || b.Type == api.GuestBlockTypeLink {
			s = append(s, fmt.Sprintf("--button:%s;--edge:%s;--on:%s", c, c, parse(c).on()))
		} else {
			s = append(s, "--text:"+c, "--soft:"+c)
		}
	}
	height := 24
	if b.Type == api.GuestBlockTypeImage {
		height = 96
	}
	if b.Height != nil {
		height = min(max(*b.Height, 8), 400)
	}
	if b.Type == api.GuestBlockTypeImage || b.Type == api.GuestBlockTypeSpace {
		s = append(s, fmt.Sprintf("--height:%dpx", height))
	}
	return class, template.CSS(strings.Join(s, ";"))
}

// Preview makes the page for settings that are not in force, as a guest would see it.
func (m *Manager) Preview(c model.Config, what api.PortalPreviewRequestView, editing bool) (string, error) {
	g, _ := model.Guests(c)
	v := view{Left: left(time.Duration(*g.Hours)*time.Hour - time.Minute)}
	switch what {
	case api.PortalPreviewRequestViewConnected:
		v.In = true
	case api.PortalPreviewRequestViewError:
		// A button to accept terms hardly fails, so another form shows it if there is one.
		v.Error = "This is not correct. Check it and try again."
		for _, b := range *model.GuestPage(g).Blocks {
			if x, form := model.GuestMethod(b.Type); form && (v.Method == "" || v.Method == api.GuestAccessMethodsTerms) {
				v.Method = x
			}
		}
	}
	var out bytes.Buffer
	err := pageTemplate.Execute(&out, m.page(g, v, editing))
	return out.String(), err
}
