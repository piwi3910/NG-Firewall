// Command catalog writes the list of DNS providers with the settings each one needs.
// It takes them from the descriptions that come with lego. make generate runs it.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/go-acme/lego/v5/providers/dns"
)

type setting struct {
	Name     string `json:"name"`
	Env      string `json:"env"`
	Label    string `json:"label"`
	Help     string `json:"help,omitempty"`
	Secret   bool   `json:"secret,omitempty"`
	Required bool   `json:"required,omitempty"`
	More     bool   `json:"more,omitempty"` // rarely needed
	File     bool   `json:"file,omitempty"` // the provider wants the path of a file with the value
}

type provider struct {
	Code    string `json:"code"`
	Lego    string `json:"lego,omitempty"` // the name there, if it is another
	Name    string `json:"name"`
	URL     string `json:"url,omitempty"`
	Popular bool   `json:"popular,omitempty"`
	// Token describes the secret of providers that need only one.
	Token    *setting  `json:"token,omitempty"`
	State    string    `json:"state,omitempty"` // names a file that the provider keeps
	Settings []setting `json:"settings,omitempty"`
}

// skip has providers that make no sense here: they run a program of the user, ask at
// a keyboard, or are replaced by another entry.
var skip = []string{"exec", "manual", "gandi", "dnsupdate"}

// popular come first in menus.
var popular = []string{"cloudflare", "route53", "azuredns", "gcloud", "digitalocean", "duckdns", "gandi", "godaddyv3", "hetzner", "ionos", "namecheap", "ovh", "porkbun"}

var names = map[string]string{
	"route53": "Amazon Route 53", "gandi": "Gandi", "godaddyv3": "GoDaddy", "azuredns": "Azure DNS", "duckdns": "Duck DNS",
	"httpreq": "Your own web service (HTTP request)", "acmedns": "acme-dns", "gcloud": "Google Cloud DNS", "ovh": "OVHcloud", "hetzner": "Hetzner",
}

// tokens name the one secret where the description lists other ways too.
var tokens = map[string]string{"cloudflare": "CF_DNS_API_TOKEN", "gandi": "GANDIV5_PERSONAL_ACCESS_TOKEN", "hetzner": "HETZNER_API_TOKEN"}

// needed replaces what the provider itself says is required.
var needed = map[string][]string{
	"route53":     {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"},
	"lightsail":   {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "DNS_ZONE"},
	"azuredns":    {"AZURE_TENANT_ID", "AZURE_CLIENT_ID"},
	"gcloud":      {"GCE_SERVICE_ACCOUNT_FILE"},
	"ovh":         {"OVH_ENDPOINT"},
	"acmedns":     {"ACME_DNS_API_BASE"},
	"dnsimple":    {"DNSIMPLE_OAUTH_TOKEN"},
	"cloudns":     {"CLOUDNS_AUTH_PASSWORD"},
	"hyperone":    {"HYPERONE_PASSPORT_LOCATION"},
	"liquidweb":   {"LWAPI_USERNAME", "LWAPI_PASSWORD"},
	"versio":      {"VERSIO_USERNAME", "VERSIO_PASSWORD"},
	"webglobe":    {"WEBGLOBE_LOGIN", "WEBGLOBE_API_KEY"},
	"vegadns":     {"VEGADNS_URL", "SECRET_VEGADNS_KEY", "SECRET_VEGADNS_SECRET"},
	"edgedns":     {"AKAMAI_HOST", "AKAMAI_CLIENT_TOKEN", "AKAMAI_CLIENT_SECRET", "AKAMAI_ACCESS_TOKEN"},
	"joker":       {},
	"oraclecloud": {"OCI_TENANCY_OCID", "OCI_USER_OCID", "OCI_FINGERPRINT", "OCI_PRIVATE_KEY_PATH", "OCI_REGION", "OCI_COMPARTMENT_OCID"},
}

// files are settings with the path of a file. The user gives the contents.
var files = []string{"GCE_SERVICE_ACCOUNT_FILE", "TRANSIP_PRIVATE_KEY_PATH", "OCI_PRIVATE_KEY_PATH", "AZURE_CLIENT_CERTIFICATE_PATH", "HYPERONE_PASSPORT_LOCATION", "INFOBLOX_CA_CERTIFICATE"}

// unused are settings for another way of running, such as in the cloud itself.
var unused = regexp.MustCompile(`_(POLLING_INTERVAL|HTTP_TIMEOUT|SEQUENCE_INTERVAL)$|^(AWS_(PROFILE|SDK_LOAD_CONFIG|SHARED_CREDENTIALS_FILE|MAX_RETRIES|WAIT_FOR_RECORD_SETS_CHANGED)|GCE_SERVICE_ACCOUNT|GCE_ACCESS_TOKEN|AKAMAI_EDGERC.*|OCI_(CONFIG_FILE|PROFILE|AUTH_TYPE|CONFIG_PROFILE)|ACME_DNS_STORAGE.*|AZURE_(AUTH_METHOD|AUTH_MSI_TIMEOUT|OIDC.*|METADATA_ENDPOINT))$|^CF_API_(EMAIL|KEY)$`)

// rare are needed by few, although the description has them among the credentials.
var rare = []string{"AWS_ASSUME_ROLE_ARN", "AWS_EXTERNAL_ID", "AWS_REGION", "AWS_HOSTED_ZONE_ID", "GCE_PROJECT", "OVH_ACCESS_TOKEN", "AZURE_CLIENT_CERTIFICATE_PATH", "AKAMAI_ACCOUNT_SWITCH_KEY", "OCI_PRIVATE_KEY_PASSWORD"}

var labels = map[string]string{
	"CF_DNS_API_TOKEN": "API token", "CF_ZONE_API_TOKEN": "Second token, for finding the zone", "AWS_HOSTED_ZONE_ID": "Hosted zone ID", "AWS_REGION": "Region",
	"GCE_SERVICE_ACCOUNT_FILE": "Key of the service account", "GANDIV5_PERSONAL_ACCESS_TOKEN": "Personal access token",
	"GCE_PROJECT": "Project", "OCI_PRIVATE_KEY_PATH": "Private key", "TRANSIP_PRIVATE_KEY_PATH": "Private key", "AZURE_CLIENT_CERTIFICATE_PATH": "Client certificate with its key",
	"ACME_DNS_API_BASE": "Address of the acme-dns server",
}

var helps = map[string]string{
	"CF_DNS_API_TOKEN":    "Make it at Cloudflare under My profile, API tokens, with the template Edit zone DNS",
	"CF_ZONE_API_TOKEN":   "Only if the first token may not read zones",
	"AWS_ACCESS_KEY_ID":   "Of an IAM user that may change records in Route 53",
	"AWS_REGION":          "Empty means us-east-1. Route 53 itself has no regions",
	"AWS_HOSTED_ZONE_ID":  "Empty means that the firewall looks for the zone",
	"AWS_ASSUME_ROLE_ARN": "Role to take on, if the zone is in another account", "AWS_EXTERNAL_ID": "For that role, if it asks for one",
	"GCE_SERVICE_ACCOUNT_FILE": "Contents of the JSON file with the key", "GCE_PROJECT": "Empty means the project of the service account",
	"AZURE_CLIENT_SECRET": "Of the app registration", "OVH_ENDPOINT": "ovh-eu, ovh-ca or ovh-us",
}

var openSetting = regexp.MustCompile(`(USER|USERNAME|USER_ID|EMAIL|MAIL|REGION|ENDPOINT|URL|HOST|SERVER|DOMAIN|ZONE|PROJECT|LOGIN|_ID|_NAME|ACCOUNT|ORG|ORGANIZATION|TENANT|BASE|MODE|ENVIRONMENT|FINGERPRINT|OCID|CUSTOMER_NUMBER|API_USER|NAMESPACE|VIEW|VERSION|ENV|TTL|TIMEOUT|ARN|RAM_ROLE|NICKNAME|REFERENCE|SERVICE_CODE|HOSTNAME|ADDRESS|DNS_NAME)$`)
var secretSetting = regexp.MustCompile(`TOKEN|SECRET|PASS|PRIVATE_KEY|CREDENTIAL|API_?KEY$|_KEY$|^GCE_SERVICE_ACCOUNT_FILE$|HMAC|SIGNATURE|CLIENT_CERTIFICATE|PASSPORT`)
var publicID = regexp.MustCompile(`(ACCESS_KEY_ID|TOKEN_ID|KEY_ID|TOKEN_NAME|KEY_NAME|SECRET_ID|TOKEN_URL|CREDENTIAL_ID|CREDENTIAL_NAME)$`)

var acronyms = map[string]string{"api": "API", "id": "ID", "url": "URL", "dns": "DNS", "ttl": "TTL", "ocid": "OCID", "ip": "IP", "http": "HTTP", "arn": "ARN", "ca": "CA", "ssl": "SSL", "tls": "TLS", "iam": "IAM", "otp": "one-time password", "totp": "one-time password", "msi": "MSI"}

var notes = regexp.MustCompile("(?i)\\s*\\([^()]*(_FILE`?|since v[0-9.]+|ignored if)[^()]*\\)|Managed by (the AWS client|STS AssumeRole API operation|the AWS Role ARN)\\.?|\\s*\\(it can be empty if[^()]*\\)")

func label(env, prefix string) string {
	if l := labels[env]; l != "" {
		return l
	}
	switch {
	case strings.HasSuffix(env, "_PROPAGATION_TIMEOUT"):
		return "Longest wait for the record"
	case strings.HasSuffix(env, "_TTL"):
		return "Lifetime of the record"
	}
	words := strings.Split(strings.ToLower(strings.TrimPrefix(env, prefix)), "_")
	for i, w := range words {
		if a := acronyms[w]; a != "" {
			words[i] = a
		}
	}
	s := strings.Join(words, " ")
	return strings.ToUpper(s[:1]) + s[1:]
}

func help(env, about, label string) string {
	if h := helps[env]; h != "" {
		return h
	}
	if slices.Contains(files, env) {
		return "Contents of the file"
	}
	about = strings.TrimSpace(strings.ReplaceAll(notes.ReplaceAllString(about, ""), "`", ""))
	about = strings.TrimSuffix(about, ".")
	plain := func(s string) string { return regexp.MustCompile(`[^a-z0-9]`).ReplaceAllString(strings.ToLower(s), "") }
	if about == "" || strings.Contains(plain(label), plain(about)) {
		return ""
	}
	if env := regexp.MustCompile(`\[(.*?)\]\((.*?)\)`); env.MatchString(about) {
		about = env.ReplaceAllString(about, "$1, $2")
	}
	return strings.ToUpper(about[:1]) + about[1:]
}

// common returns what the names of all settings start with, up to an underscore.
func common(envs []string) string {
	if len(envs) == 0 {
		return ""
	}
	p := envs[0]
	for _, e := range envs {
		for !strings.HasPrefix(e, p) {
			p = p[:len(p)-1]
		}
	}
	return p[:strings.LastIndex(p, "_")+1]
}

// required asks the provider what is missing when nothing is set.
func required(code string) []string {
	cmd := exec.Command(os.Args[0], "-missing", code)
	cmd.Env = []string{"HOME=/nonexistent", "AWS_EC2_METADATA_DISABLED=true"}
	b, _ := cmd.Output()
	_, list, ok := strings.Cut(string(b), "some credentials information are missing: ")
	if !ok {
		return nil
	}
	return regexp.MustCompile(`[A-Z][A-Z0-9_]+`).FindAllString(strings.SplitN(list, "\n", 2)[0], -1)
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "-missing" {
		_, err := dns.NewDNSChallengeProviderByName(os.Args[2])
		fmt.Println(err)
		return
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(lego, to string) error {
	found, err := filepath.Glob(filepath.Join(lego, "providers/dns/*/*.toml"))
	if err != nil || len(found) == 0 {
		return fmt.Errorf("no descriptions in %s: %w", lego, err)
	}
	var out []provider
	for _, f := range found {
		var d struct {
			Name, URL, Code string
			Configuration   struct{ Credentials, Additional map[string]string }
		}
		if _, err := toml.DecodeFile(f, &d); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if slices.Contains(skip, d.Code) || strings.Contains(d.Name, "DEPRECATED") {
			continue
		}
		p := provider{Code: d.Code, Name: d.Name, URL: d.URL}
		if d.Code == "gandiv5" {
			p.Code, p.Lego = "gandi", d.Code
		}
		if n := names[p.Code]; n != "" {
			p.Name = n
		}
		p.Popular = slices.Contains(popular, p.Code)
		if p.Code == "acmedns" {
			p.State = "ACME_DNS_STORAGE_PATH"
		}
		must, own := needed[d.Code]
		if !own {
			must = required(d.Code)
		}
		var envs []string
		for _, m := range []map[string]string{d.Configuration.Credentials, d.Configuration.Additional} {
			for e, about := range m {
				if regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`).MatchString(e) && !strings.HasPrefix(about, "Alias to") && !strings.Contains(strings.ToLower(about), "deprecated") && (!unused.MatchString(e) || slices.Contains(must, e)) {
					envs = append(envs, e)
				}
			}
		}
		slices.Sort(envs)
		envs = slices.Compact(envs)
		prefix := common(envs)
		if own := strings.ToUpper(d.Code) + "_"; prefix == "" && slices.ContainsFunc(envs, func(e string) bool { return strings.HasPrefix(e, own) }) {
			prefix = own
		}
		for _, e := range envs {
			about, credential := d.Configuration.Credentials[e]
			if !credential {
				about = d.Configuration.Additional[e]
			}
			s := setting{Name: strings.ReplaceAll(strings.ToLower(e), "_", "-"), Env: e, Label: label(e, prefix), Required: slices.Contains(must, e), File: slices.Contains(files, e)}
			s.Help = help(e, about, s.Label)
			s.More = !s.Required && (!credential || slices.Contains(rare, e))
			switch {
			case publicID.MatchString(e):
			case secretSetting.MatchString(e):
				s.Secret = true
			case credential && !openSetting.MatchString(e):
				s.Secret = true
			}
			p.Settings = append(p.Settings, s)
		}
		slices.SortStableFunc(p.Settings, func(a, b setting) int {
			rank := func(s setting) int {
				at := 1000
				if i := slices.Index(must, s.Env); i >= 0 {
					at = i
				} else if s.More {
					at = 2000
				}
				return at
			}
			return rank(a) - rank(b)
		})
		token := tokens[p.Code]
		if token == "" && len(must) == 1 {
			credentials := slices.DeleteFunc(slices.Clone(p.Settings), func(s setting) bool { return s.More })
			if len(credentials) == 1 && credentials[0].Secret && !credentials[0].File {
				token = credentials[0].Env
			}
		}
		if i := slices.IndexFunc(p.Settings, func(s setting) bool { return s.Env == token }); i >= 0 {
			t := p.Settings[i]
			t.Required = true
			p.Token = &t
			p.Settings = slices.Delete(p.Settings, i, i+1)
			for i := range p.Settings {
				p.Settings[i].Required, p.Settings[i].More = false, true
			}
		} else if token != "" {
			return fmt.Errorf("%s has no setting %s", p.Code, token)
		}
		out = append(out, p)
	}
	out = append(out, provider{Code: "rfc2136", Lego: "dnsupdate", Name: "Your own DNS server (RFC 2136)", Popular: true,
		Token: &setting{Name: "token", Env: "DNSUPDATE_TSIG_SECRET", Label: "Secret of the key", Secret: true, Required: true}})
	slices.SortFunc(out, func(a, b provider) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	b.WriteString("[\n")
	for i, p := range out {
		if i > 0 {
			b.Truncate(b.Len() - 1)
			b.WriteString(",\n")
		}
		if err := e.Encode(p); err != nil {
			return err
		}
	}
	b.WriteString("]\n")
	return os.WriteFile(to, b.Bytes(), 0o644)
}
