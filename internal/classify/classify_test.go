package classify

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

func tcp4(fromClient bool, seq uint32, data string) []byte {
	b := make([]byte, 40, 40+len(data))
	b[0], b[9] = 0x45, 6
	binary.BigEndian.PutUint16(b[2:], uint16(40+len(data)))
	copy(b[12:], []byte{10, 0, 0, 1, 10, 0, 0, 2})
	binary.BigEndian.PutUint16(b[20:], 40000)
	binary.BigEndian.PutUint16(b[22:], 2222)
	if !fromClient {
		copy(b[12:], []byte{10, 0, 0, 2, 10, 0, 0, 1})
		binary.BigEndian.PutUint16(b[20:], 2222)
		binary.BigEndian.PutUint16(b[22:], 40000)
	}
	binary.BigEndian.PutUint32(b[24:], seq)
	b[32] = 0x50
	return append(b, data...)
}

func TestJudge(t *testing.T) {
	c := New(apps.New(nil))
	now := time.Now()
	ssh := Number(c.catalog, "ssh")
	const other = 0x01000000 // of policy routing
	step := func(what string, fromClient bool, b []byte, verdict, mark uint32) {
		t.Helper()
		if v, m := c.judge(fromClient, other, b, now); v != verdict || m != other|mark {
			t.Errorf("%s: %d %x", what, v, m)
		}
	}
	step("without data", true, tcp4(true, 1, ""), accept, Seen)
	step("greeting", false, tcp4(false, 1, "SSH-2.0-x\r\n"), accept, Seen)
	step("next packet of the client", true, tcp4(true, 1, ""), repeat, ssh)
	if len(c.flows) != 0 {
		t.Error("remembers a finished connection")
	}
	step("request", true, tcp4(true, 1, "GET / HTTP/1.1\r\nHost: x.netflix.com\r\n\r\n"), repeat, Number(c.catalog, "netflix"))
	step("not IP", true, []byte("nonsense"), repeat, Number(c.catalog, apps.Unknown))
	step("without data", true, tcp4(true, 1, ""), accept, Seen)
	c.judge(true, 0, []byte{0x45}, now.Add(2*forget))
	c.judge(true, 0, tcp4(true, 1, "SSH-2.0-x"), now.Add(2*forget))
	if len(c.flows) != 0 {
		t.Error("remembers a connection that went silent")
	}
}

func TestJudgeSite(t *testing.T) {
	c := New(apps.New(nil))
	c.Judges.Use([]websites.Filter{{Name: "other", OnlyAllowed: true, Allow: []string{"x.org"}}, {Name: "kids", Block: []string{"netflix.com"}}})
	const other = 0x01000000 | 0x00001000
	now, netflix := time.Now(), Number(c.catalog, "netflix")
	ask := func(host string, filter uint32) uint32 {
		b := tcp4(true, 1, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
		c.judge(true, 0, b, now)
		v, m := c.judgeSite(other|filter, b)
		if v != repeat {
			t.Errorf("%s: verdict %d", host, v)
		}
		return m
	}
	if m := ask("www.netflix.com", 2); m != other|netflix|Blocked {
		t.Errorf("blocked site: %x", m)
	}
	if m := ask("example.com", 2); m != other|Number(c.catalog, "web")|Passed {
		t.Errorf("other site: %x", m)
	}
	if m := ask("example.com", 1); m&Blocked == 0 {
		t.Errorf("site that is not allowed: %x", m)
	}
	if m := ask("x.org", 7); m&Blocked == 0 {
		t.Errorf("filter that is not known yet: %x", m)
	}
	if v, m := c.judgeSite(2, tcp4(true, 1, "")); v != repeat || m != Number(c.catalog, apps.Unknown)|Passed {
		t.Errorf("connection that nobody saw: %d %x", v, m)
	}
	if len(c.sites) != 0 {
		t.Error("remembers finished connections")
	}
}
