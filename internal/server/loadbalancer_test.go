package server

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const proxyStats = `# pxname,svname,qcur,scur,smax,slim,stot,bin,bout,dreq,dresp,ereq,econ,eresp,wretr,wredis,status,weight,bck,chkdown,lastchg,downtime,rate,check_desc,last_chk,hrsp_2xx,hrsp_5xx,rtime,ctime,ttime,mode,addr,srid,
svc_shop,web1,0,2,5,20,90,10,20,0,0,0,1,0,0,0,UP,1,0,0,60,0,3,,,88,1,12,1,20,http,192.168.1.10:80,,
svc_shop,web2,0,0,1,,10,1,2,0,0,0,0,0,0,0,DOWN,1,1,2,5,9,0,Layer4 timeout,,9,0,0,0,0,http,192.168.1.11:80,,
svc_shop,web3,0,0,1,,10,1,2,0,0,0,0,0,0,0,UP,0,0,2,5,9,0,,,9,0,0,0,0,http,192.168.1.12:80,,
svc_shop,pod-1,0,0,0,,0,0,0,0,0,0,0,0,0,0,MAINT (resolution),1,0,0,5,9,0,,,0,0,0,0,0,http,,1,
svc_shop,BACKEND,4,2,5,,100,11,22,0,0,0,1,1,2,1,UP,2,1,0,60,0,3,,,97,1,12,1,20,http,,,
svc_shop::api,x1,0,1,1,,7,1,1,0,0,0,0,0,0,0,no check,1,0,0,60,0,1,,,7,0,1,1,1,http,192.168.1.13:80,,
svc_shop::api,BACKEND,1,1,1,,7,1,1,0,0,0,0,0,0,0,UP,1,0,0,60,0,1,,,7,0,1,1,1,http,,,
`

func TestStatusOfALoadBalancer(t *testing.T) {
	servers := []api.PublishedServer{{Name: "web1"}, {Name: "web2"}, {Name: "web3"}, {Name: "pod"}}
	rows := statRows(proxyStats)
	l := publishedStatus([]api.PublishedService{{Name: "shop", Mode: "http", Servers: servers, Pool: &api.ServerPool{Name: "web"}}}, rows)
	p := l[0]
	if !p.Up || *p.Pool != "web" || p.TotalConnections != 107 || *p.Queued != 5 || *p.Errors != 2 || *p.Retries != 3 || p.Answers.Ok != 104 || p.Times.Response != 12 {
		t.Errorf("backend %+v", p)
	}
	var got []string
	for _, x := range p.Servers {
		got = append(got, x.Name+" "+string(x.State)+" "+model.Str(x.Entry)+" "+model.Str(x.Check))
	}
	if want := "web1 up web1 |web2 down web2 Layer4 timeout|web3 draining web3 |api/x1 unchecked  "; strings.Join(got, "|") != want {
		t.Errorf("servers %q, want %q", strings.Join(got, "|"), want)
	}
	if up, all := working(p); up != 2 || all != 3 {
		t.Errorf("%d of %d work", up, all)
	}
}

func TestNewsOfALoadBalancer(t *testing.T) {
	var b balancing
	state := func(one, two api.PublishedServerStatusState) []api.PublishedStatus {
		pool := "web"
		s := []api.PublishedServerStatus{{Name: "a", State: one}, {Name: "b", State: two}}
		return []api.PublishedStatus{{Name: "inside", Pool: &pool, Servers: s}, {Name: "outside", Pool: &pool, Servers: s}}
	}
	const up, down, off = api.PublishedServerStatusStateUp, api.PublishedServerStatusStateDown, api.PublishedServerStatusStateDisabled
	for i, x := range []struct {
		one, two api.PublishedServerStatusState
		unsure   map[string]bool
		want     string
	}{
		{up, up, nil, ""},
		{down, up, nil, "load-balancer-server-down"},
		{down, down, nil, "load-balancer-server-down load-balancer-down"},
		// A restart makes them look good until the first check.
		{up, up, map[string]bool{"svc_inside a": true, "svc_inside b": true, "svc_outside a": true, "svc_outside b": true}, ""},
		{up, down, nil, "load-balancer-server-up load-balancer-up"},
		// Somebody turned it off, which is no problem.
		{up, off, nil, ""},
	} {
		var got []string
		for _, e := range b.changes(state(x.one, x.two), x.unsure) {
			got = append(got, e[0])
		}
		if strings.Join(got, " ") != x.want {
			t.Errorf("step %d: %q, want %q", i, strings.Join(got, " "), x.want)
		}
	}
}
