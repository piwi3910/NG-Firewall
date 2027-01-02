package ddns

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ddns/services"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// say answers requests by how they start, and lists those that change something.
func say(t *testing.T, answers map[string]string) (*Updater, *[]string) {
	var wrote []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		line := r.Method + " " + r.Host + r.URL.String()
		best := ""
		for k := range answers {
			if strings.HasPrefix(line, k) && len(k) > len(best) {
				best = k
			}
		}
		if r.Method != "GET" && !strings.Contains(best, "#") && !strings.HasPrefix(answers[best], "?") {
			wrote = append(wrote, line+" "+string(b))
		}
		if best == "" && r.Method == "GET" {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"message":"not found"}`)
			return
		}
		_, _ = io.WriteString(w, strings.TrimPrefix(answers[best], "?"))
	}))
	t.Cleanup(s.Close)
	u := updater(t)
	u.client = to(s)
	return u, &wrote
}

// TestHosts checks what each company gets to see when the address of a name changes, and when there is none
// yet. The name is in example.com, so they are first asked for home.example.com. In answers, ? marks a request
// that only reads although it is not a GET.
func TestHosts(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	private := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	google, _ := json.Marshal(map[string]string{"client_email": "a@b", "private_key": private, "project_id": "p1"})
	for _, x := range []struct {
		host     string
		settings map[string]string
		answers  map[string]string
		want     string // parts of the last change, with … between
	}{
		{"digitalocean", nil, map[string]string{"GET api.digitalocean.com/v2/domains/example.com/records?type=A&name=home.example.com": `{"domain_records":[{"id":7,"data":"203.0.113.1"}]}`},
			`PUT api.digitalocean.com/v2/domains/example.com/records/7 …"data":"203.0.113.9"…"name":"home"`},
		{"digitalocean", nil, map[string]string{"GET api.digitalocean.com/v2/domains/example.com/": `{"domain_records":[]}`}, `POST api.digitalocean.com/v2/domains/example.com/records …"data":"203.0.113.9"`},
		{"hetzner", nil, map[string]string{"GET api.hetzner.cloud/v1/zones/example.com": `{}`}, `POST api.hetzner.cloud/v1/zones/example.com/rrsets/home/A/actions/set_records {"records":[{"value":"203.0.113.9"}]}`},
		{"gandi", nil, map[string]string{"GET api.gandi.net/v5/livedns/domains/example.com": `{}`}, `PUT api.gandi.net/v5/livedns/domains/example.com/records/home/A …"rrset_values":["203.0.113.9"]`},
		{"godaddy", nil, map[string]string{"GET api.godaddy.com/v1/domains/example.com/records/A/home": `[]`}, `PUT api.godaddy.com/v1/domains/example.com/records/A/home [{"data":"203.0.113.9"`},
		{"porkbun", nil, map[string]string{"POST api.porkbun.com/api/json/v3/dns/retrieveByNameType/example.com/A/home": `?{"records":[{"id":"5","content":"203.0.113.1"}]}`, "POST api.porkbun.com/api/json/v3/dns/retrieveByNameType/home.example.com/A": `?{"records":[]}`},
			`POST api.porkbun.com/api/json/v3/dns/create/home.example.com …`},
		{"linode", nil, map[string]string{"GET api.linode.com/v4/domains": `{"data":[{"id":3}]}`, "GET api.linode.com/v4/domains/3/records": `{"data":[{"id":9,"type":"AAAA","name":""},{"id":8,"type":"A","name":"","target":"203.0.113.1"}]}`},
			`PUT api.linode.com/v4/domains/3/records/8 {"target":"203.0.113.9"}`},
		{"vultr", nil, map[string]string{"GET api.vultr.com/v2/domains/example.com/records": `{"records":[{"id":"r","type":"A","name":"home","data":"203.0.113.1"}]}`}, `PATCH api.vultr.com/v2/domains/example.com/records/r {"data":"203.0.113.9"}`},
		{"name-com", nil, map[string]string{"GET api.name.com/v4/domains/example.com/records": `{"records":[{"id":4,"type":"A","host":"home","answer":"203.0.113.1"}]}`}, `PUT api.name.com/v4/domains/example.com/records/4 …"answer":"203.0.113.9"`},
		{"dnsimple", nil, map[string]string{"GET api.dnsimple.com/v2/whoami": `{"data":{"account":{"id":1}}}`, "GET api.dnsimple.com/v2/1/zones/example.com/records": `{"data":[{"id":2,"content":"203.0.113.1"}]}`}, `PATCH api.dnsimple.com/v2/1/zones/example.com/records/2 {"content":"203.0.113.9"}`},
		{"luadns", nil, map[string]string{"GET api.luadns.com/v1/zones": `[{"id":1,"name":"example.com"}]`, "GET api.luadns.com/v1/zones/1/records": `[{"id":2,"name":"home.example.com.","type":"A","content":"203.0.113.1"}]`}, `PUT api.luadns.com/v1/zones/1/records/2 …"name":"home.example.com."`},
		{"scaleway", nil, map[string]string{"GET api.scaleway.com/domain/v2beta1/dns-zones?dns_zone=example.com": `{"dns_zones":[{}]}`, "GET api.scaleway.com/domain/v2beta1/dns-zones?dns_zone=home": `{"dns_zones":[]}`}, `PATCH api.scaleway.com/domain/v2beta1/dns-zones/example.com/records …"id_fields":{"name":"home","type":"A"}`},
		{"ns1", nil, map[string]string{"GET api.nsone.net/v1/zones/example.com?": `{}`}, `PUT api.nsone.net/v1/zones/example.com/home.example.com/A …"answers":[{"answer":["203.0.113.9"]}]`},
		{"dnspod", nil, map[string]string{"POST dnsapi.cn/Record.List": `?{"status":{"code":"1"},"records":[{"id":"6","type":"A","name":"@","value":"203.0.113.1","line":"x"}]}`, "POST dnsapi.cn/Record.Modify": `{"status":{"code":"1"}}`}, `POST dnsapi.cn/Record.Modify …record_id=6…value=203.0.113.9`},
		{"servercow", nil, map[string]string{"GET api.servercow.de/dns/v1/domains/example.com": `[]`, "POST api.servercow.de": `{"message":"ok"}`}, `POST api.servercow.de/dns/v1/domains/example.com …"name":"home"`},
		{"bunny", nil, map[string]string{"GET api.bunny.net/dnszone?": `{"Items":[{"Id":1,"Domain":"example.com"}]}`, "GET api.bunny.net/dnszone/1": `{"Records":[{"Id":2,"Type":0,"Name":"home","Value":"203.0.113.1"}]}`}, `POST api.bunny.net/dnszone/1/records/2 {"Id":2,`},
		{"netlify", nil, map[string]string{"GET api.netlify.com/api/v1/dns_zones/example_com/dns_records": `[{"id":"a","hostname":"home.example.com","type":"A","value":"203.0.113.1"}]`}, `DELETE api.netlify.com/api/v1/dns_zones/example_com/dns_records/a`},
		{"spaceship", nil, map[string]string{"GET spaceship.dev/api/v1/dns/records/example.com": `{"items":[{"type":"A","name":"home","address":"203.0.113.1"}],"total":1}`}, `DELETE spaceship.dev/api/v1/dns/records/example.com …"address":"203.0.113.1"`},
		{"hostinger", nil, map[string]string{"GET developers.hostinger.com/api/dns/v1/zones/example.com": `[]`}, `PUT developers.hostinger.com/api/dns/v1/zones/example.com …"content":"203.0.113.9"`},
		{"vercel", nil, map[string]string{"GET api.vercel.com/v4/domains/example.com/records": `{"records":[{"id":"q","type":"A","name":"home","value":"203.0.113.1"}],"pagination":{"next":null}}`}, `PATCH api.vercel.com/v1/domains/records/q?teamId=me {"value":"203.0.113.9"}`},
		{"ionos", nil, map[string]string{"GET api.hosting.ionos.com/dns/v1/zones": `[{"id":"z","name":"example.com"}]`, "GET api.hosting.ionos.com/dns/v1/zones/z?recordType=A&recordName=home.example.com": `{"records":[]}`}, `POST api.hosting.ionos.com/dns/v1/zones/z/records [{"content":"203.0.113.9"`},
		{"mythic-beasts", nil, map[string]string{"GET api.mythic-beasts.com/dns/v2/zones/example.com/records": `{}`}, `PUT api.mythic-beasts.com/dns/v2/zones/example.com/records/home/A …"data":"203.0.113.9"`},
		{"powerdns", nil, map[string]string{"GET pdns.example.net:8081/api/v1/servers/localhost/zones/example.com.": `{}`}, `PATCH pdns.example.net:8081/api/v1/servers/localhost/zones/example.com. …"name":"home.example.com."`},
		{"namesilo", nil, map[string]string{"GET www.namesilo.com/api/": `{"reply":{"code":200,"detail":"no domain"}}`}, ``},
		{"dreamhost", nil, map[string]string{"GET api.dreamhost.com/": `{"result":"error","data":"invalid_api_key"}`}, ``},
		{"nearlyfreespeech", nil, map[string]string{"POST api.nearlyfreespeech.net/dns/home.example.com/listRRs": `?[]`}, `POST api.nearlyfreespeech.net/dns/home.example.com/addRR data=203.0.113.9`},
		{"dnsmadeeasy", nil, map[string]string{"GET api.dnsmadeeasy.com/V2.0/dns/managed/name?domainname=example.com": `{"id":1}`, "GET api.dnsmadeeasy.com/V2.0/dns/managed/1/records": `{"data":[{"id":2,"type":"A","name":"home","value":"203.0.113.1"}]}`}, `PUT api.dnsmadeeasy.com/V2.0/dns/managed/1/records/2 …"id":2`},
		{"route53", nil, map[string]string{"GET route53.amazonaws.com/2013-04-01/hostedzonesbyname": `<R><HostedZones><HostedZone><Id>/hostedzone/Z1</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></HostedZones></R>`},
			`POST route53.amazonaws.com/2013-04-01/hostedzone/Z1/rrset <ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeBatch><Changes><Change><Action>UPSERT</Action><ResourceRecordSet><Name>home.example.com.</Name><Type>A</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>203.0.113.9</Value>`},
		{"alibaba", nil, map[string]string{"GET alidns.aliyuncs.com/": `{"DomainRecords":{"Record":[{"RecordId":"1","RR":"@","Type":"A","Value":"203.0.113.9"}]}}`}, ``},
		{"netcup", map[string]string{"netcup-customer-number": "1"}, map[string]string{"POST ccp.netcup.net/": `{"status":"success","responsedata":{"apisessionid":"s","dnsrecords":[{"id":"3","hostname":"@","type":"A","destination":"203.0.113.1"}]}}`}, `POST ccp.netcup.net/run/webservice/servers/endpoint.php?JSON …"updateDnsRecords"…"destination":"203.0.113.9"…"id":"3"`},
		{"transip", map[string]string{"transip-account-name": "me", "transip-private-key-path": private}, map[string]string{"POST api.transip.nl/v6/auth": `?{"token":"t"}`, "GET api.transip.nl/v6/domains/example.com/dns": `{"dnsEntries":[{"name":"home","expire":900,"type":"A","content":"203.0.113.1"}]}`},
			`PATCH api.transip.nl/v6/domains/example.com/dns {"dnsEntry":{"name":"home","expire":900,"type":"A","content":"203.0.113.9"}}`},
		{"google-cloud", map[string]string{"gce-service-account-file": string(google)}, map[string]string{"POST oauth2.googleapis.com/token": `?{"access_token":"t","token_type":"Bearer","expires_in":3600}`, "GET dns.googleapis.com/dns/v1/projects/p1/managedZones?dnsName=example.com.": `{"managedZones":[{"name":"zone"}]}`, "GET dns.googleapis.com/dns/v1/projects/p1/managedZones?dnsName=home": `{}`},
			`POST dns.googleapis.com/dns/v1/projects/p1/managedZones/zone/rrsets …"rrdatas":["203.0.113.9"]`},
		{"azure", map[string]string{"azure-tenant-id": "t", "azure-client-id": "c", "azure-client-secret": "s", "azure-subscription-id": "1", "azure-resource-group": "g"}, map[string]string{"POST login.microsoftonline.com/t/oauth2/v2.0/token": `?{"access_token":"t"}`, "GET management.azure.com/subscriptions/1/resourceGroups/g/providers/Microsoft.Network/dnsZones/example.com?": `{}`},
			`PUT management.azure.com/subscriptions/1/resourceGroups/g/providers/Microsoft.Network/dnsZones/example.com/A/home?api-version=2018-05-01 …"ipv4Address":"203.0.113.9"`},
	} {
		t.Run(x.host, func(t *testing.T) {
			u, wrote := say(t, x.answers)
			d := api.DynamicDns{Hostname: "home.example.com", Provider: x.host, Username: model.Ptr("me"), Password: model.Ptr("pw"), Url: model.Ptr("http://pdns.example.net:8081/")}
			s, _ := services.Find(x.host)
			l := login{username: "me", password: "pw", address: model.Str(d.Url), settings: x.settings}
			err := u.viaHost(context.Background(), s, d, l, []netip.Addr{netip.MustParseAddr("203.0.113.9")})
			if x.want == "" {
				if bad := x.host != "alibaba"; (err != nil) != bad || len(*wrote) > 0 {
					t.Errorf("error %v, changes %q", err, *wrote)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(*wrote, func(line string) bool {
				for part := range strings.SplitSeq(x.want, "…") {
					i := strings.Index(line, part)
					if i < 0 {
						return false
					}
					line = line[i+len(part):]
				}
				return true
			}) {
				t.Errorf("sent %q\nwant %s", *wrote, x.want)
			}
		})
	}
	for code := range hosts {
		if s, ok := services.Find(code); !ok || s.Update != "" {
			t.Errorf("%s has code and no entry without an address", code)
		}
	}
	for _, s := range services.All {
		if s.Update == "" && hosts[s.Code] == nil && s.Code != services.URL {
			t.Errorf("nothing updates %s", s.Code)
		}
	}
}

func TestAddresses(t *testing.T) {
	v4, v6 := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("2001:db8::1")
	for _, x := range []struct {
		code, name string
		ips        []netip.Addr
		want       string
	}{
		{"duckdns", "me.duckdns.org", []netip.Addr{v4}, "https://www.duckdns.org/update?domains=me&token=p%26w&ip=203.0.113.9"},
		{"duckdns", "me.duckdns.org", []netip.Addr{v4, v6}, "https://www.duckdns.org/update?domains=me&token=p%26w&ip=203.0.113.9&ipv6=2001%3Adb8%3A%3A1"},
		{"dynu", "a.example.com", []netip.Addr{v4}, "https://api.dynu.com/nic/update?hostname=a.example.com&myip=203.0.113.9&myipv6=no"},
		{"desec", "me.dedyn.io", []netip.Addr{v6}, "https://update.dedyn.io/?hostname=me.dedyn.io&myipv4=preserve&myipv6=2001%3Adb8%3A%3A1"},
		{"namecheap", "a.b.example.co.uk", []netip.Addr{v4}, "https://dynamicdns.park-your-domain.com/update?host=a.b&domain=example.co.uk&password=p%26w&ip=203.0.113.9"},
		{"namecheap", "example.com", []netip.Addr{v4}, "https://dynamicdns.park-your-domain.com/update?host=%40&domain=example.com&password=p%26w&ip=203.0.113.9"},
		{"dynadot", "example.com", []netip.Addr{v4}, "https://www.dynadot.com/set_ddns?containRoot=true&domain=example.com&type=A&ip=203.0.113.9&pwd=p%26w&ttl=300"},
		{"dyndns2", "a.example.com", []netip.Addr{v4}, "https://dns.example.net:8443/nic/update?hostname=a.example.com&myip=203.0.113.9"},
	} {
		s, _ := services.Find(x.code)
		got := address(s.Update, fields(s, api.DynamicDns{Hostname: x.name}, login{username: "me", password: "p&w", server: "dns.example.net:8443"}, x.ips, x.ips[0]))
		if got != x.want {
			t.Errorf("%s: %s\nwant %s", x.code, got, x.want)
		}
	}
	if got := fmt.Sprint(zones("a.example.co.uk")); got != "[a.example.co.uk example.co.uk]" {
		t.Error(got)
	}
}

func TestVerdict(t *testing.T) {
	for _, x := range []struct {
		service, answer string
		code            int
		good            bool
	}{
		{"no-ip", "good 203.0.113.9", 200, true}, {"no-ip", "nochg", 200, true}, {"no-ip", "!donator", 200, false}, {"no-ip", "", 200, false}, {"no-ip", "good", 500, false},
		{"ipv64", `{"info":"good","status":"200 OK"}`, 200, true}, {"ipv64", `{"info":"nohost"}`, 200, false},
		{"duckdns", "OK", 200, true}, {"duckdns", "KO", 200, false},
		{"njalla", `{"status":200}`, 200, true}, {"njalla", "no", 403, false},
		{"namecheap", "<r><ErrCount>0</ErrCount></r>", 200, true}, {"namecheap", "<r><ErrCount>1</ErrCount></r>", 200, false},
		{"goip", "home.example.com (203.0.113.9)", 200, true}, {"goip", "Zugriff verweigert", 200, false},
		{"dnsexit", `{"code" : 1, "message": "same"}`, 200, true}, {"dnsexit", `{"code" : 2, "message": "key"}`, 200, false},
	} {
		s, _ := services.Find(x.service)
		err := verdict(s, map[string]string{"hostname": "home.example.com"}, x.code, []byte(x.answer))
		if (err == nil) != x.good {
			t.Errorf("%s %d %q: %v", x.service, x.code, x.answer, err)
		}
	}
	if s := hide("bad token s&cret or s%26cret", []string{"", "s&cret"}); strings.Contains(s, "cret") {
		t.Errorf("the error shows the password: %s", s)
	}
}

func TestDNSAccount(t *testing.T) {
	s, _ := services.Find("porkbun")
	accounts := []api.DnsAccount{{Name: "mine", Provider: "porkbun", Settings: &[]api.DnsAccountSetting{{Name: "porkbun-api-key", Secret: model.Ptr("k")}, {Name: "porkbun-secret-api-key", Secret: model.Ptr("s")}}}}
	d := api.DynamicDns{Hostname: "a.example.com", Account: model.Ptr("mine")}
	if l, err := signIn(s, d, accounts); err != nil || l.username != "k" || l.password != "s" {
		t.Errorf("%+v %v", l, err)
	}
	before := settings(d, accounts)
	(*accounts[0].Settings)[1].Secret = model.Ptr("other")
	if settings(d, accounts) == before {
		t.Error("a new secret in the account is not noticed")
	}
}

// The example is from the documentation of Amazon.
func TestAmazonSignature(t *testing.T) {
	r, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	amazon(r, nil, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	if a := r.Header.Get("Authorization"); !strings.HasSuffix(a, "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31") {
		t.Error(a)
	}
}

func TestOwnServer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	srv := &dns.Server{Listener: l, TsigSecret: map[string]string{"key.": "c2VjcmV0"}, MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }}
	srv.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if w.TsigStatus() != nil || r.IsTsig() == nil {
			m.Rcode = dns.RcodeNotAuth
		} else if r.Opcode == dns.OpcodeUpdate {
			for _, x := range r.Ns {
				got = append(got, x.String())
			}
		} else if r.Question[0].Name == "example.com." {
			soa, _ := dns.NewRR("example.com. 60 IN SOA ns. mail. 1 2 3 4 5")
			m.Answer = append(m.Answer, soa)
		}
		m.SetTsig("key.", dns.HmacSHA256, 300, time.Now().Unix())
		_ = w.WriteMsg(m)
	})
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()
	u := updater(t)
	d := api.DynamicDns{Hostname: "home.example.com", Provider: "rfc2136", Server: model.Ptr(l.Addr().String()), Username: model.Ptr("key"), Password: model.Ptr("c2VjcmV0")}
	ips := []netip.Addr{netip.MustParseAddr("203.0.113.9")}
	if err := u.publish(context.Background(), d, nil, ips); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !strings.Contains(got[1], "home.example.com.\t60\tIN\tA\t203.0.113.9") {
		t.Errorf("%q", got)
	}
	d.Password = model.Ptr("b3RoZXI=")
	if err := u.publish(context.Background(), d, nil, ips); err == nil {
		t.Error("a wrong key works")
	}
}

// A service can repeat a password in its answer. Neither the status nor the log may show it.
func TestHiddenPassword(t *testing.T) {
	var log strings.Builder
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)
	for _, d := range []api.DynamicDns{
		{Provider: "duckdns", Hostname: "home.duckdns.org"},
		{Provider: "digitalocean", Hostname: "home.example.com"},
		{Provider: "url", Hostname: "home.example.com", Url: model.Ptr("https://dns.example/?key={password}")},
	} {
		// Near the end of what is shown, so that half of it must not stay either.
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, strings.Repeat("x", 205), " secret+word is wrong")
		}))
		u := updater(t, "203.0.113.9")
		u.client = to(s)
		d.Interface, d.Password = "dsl", model.Ptr("secret+word")
		u.due(d, nil)
		u.update(context.Background(), d, nil)
		s.Close()
		e := u.Status(model.Config{DynamicDns: &[]api.DynamicDns{d}})[0].Error
		if e == nil || strings.Contains(*e+log.String(), "secr") {
			t.Errorf("%s: %v %s", d.Provider, *e, log.String())
		}
	}
}
