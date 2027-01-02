package central

import (
	"bytes"
	"image"
	"image/png"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/guests"
)

// A firewall gets the images of the login pages that are shared with it, and no others.
func TestImagesFollow(t *testing.T) {
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewGray(image.Rect(0, 0, 3, 3))); err != nil {
		t.Fatal(err)
	}
	hub, _ := newHub(t)
	a := start(t, t.TempDir(), &machine{})
	// Nothing talks to the other side before the join.
	from, to := guests.New(t.TempDir()), guests.New(t.TempDir())
	hub.Images, a.Images = from, to
	a.join(hub, "a")
	shared, err := from.AddImage("shared.png", b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	own, err := from.AddImage("own.png", b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	a.set("guest-access page block own type image image " + own.Name)
	hub.set("central shared all all config guest-access page background-image " + shared.Name)
	eventually(t, "the image arrives", func() bool { _, _, err := to.Image(shared.Name); return err == nil })
	if all, err := to.Images(); err != nil || len(all) != 1 {
		t.Errorf("another image than the shared one came along: %v %v", all, err)
	}
}
