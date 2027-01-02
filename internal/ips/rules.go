// Package ips feeds the intrusion prevention engines: it downloads signatures,
// decides which of them stop traffic, and talks to the running engines.
package ips

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

const maxUnpacked = 512 << 20

var (
	actionRE   = regexp.MustCompile(`^(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s+(.*)$`)
	sidRE      = regexp.MustCompile(`[;(]\s*sid\s*:\s*([0-9]+)\s*;`)
	classRE    = regexp.MustCompile(`[;(]\s*classtype\s*:\s*([A-Za-z0-9_-]+)\s*;`)
	priorityRE = regexp.MustCompile(`[;(]\s*priority\s*:\s*([0-9]+)\s*;`)
	severityRE = regexp.MustCompile(`signature_severity\s+([A-Za-z]+)`)
	quietRE    = regexp.MustCompile(`[;(]\s*(flowbits\s*:\s*noalert|noalert)\s*;`)
	luaRE      = regexp.MustCompile(`[;(]\s*(lua|luajit)\s*:`)
	classDefRE = regexp.MustCompile(`^config classification:\s*([A-Za-z0-9_-]+)\s*,[^,]*,\s*([0-9]+)\s*$`)
)

// classes are the classifications that come with Suricata. Sources can add
// more.
const classes = `config classification: not-suspicious,Not Suspicious Traffic,3
config classification: unknown,Unknown Traffic,3
config classification: bad-unknown,Potentially Bad Traffic,2
config classification: attempted-recon,Attempted Information Leak,2
config classification: successful-recon-limited,Information Leak,2
config classification: successful-recon-largescale,Large Scale Information Leak,2
config classification: attempted-dos,Attempted Denial of Service,2
config classification: successful-dos,Denial of Service,2
config classification: attempted-user,Attempted User Privilege Gain,1
config classification: unsuccessful-user,Unsuccessful User Privilege Gain,1
config classification: successful-user,Successful User Privilege Gain,1
config classification: attempted-admin,Attempted Administrator Privilege Gain,1
config classification: successful-admin,Successful Administrator Privilege Gain,1
config classification: rpc-portmap-decode,Decode of an RPC Query,2
config classification: shellcode-detect,Executable code was detected,1
config classification: string-detect,A suspicious string was detected,3
config classification: suspicious-filename-detect,A suspicious filename was detected,2
config classification: suspicious-login,An attempted login using a suspicious username was detected,2
config classification: system-call-detect,A system call was detected,2
config classification: tcp-connection,A TCP connection was detected,4
config classification: trojan-activity,A Network Trojan was detected,1
config classification: unusual-client-port-connection,A client was using an unusual port,2
config classification: network-scan,Detection of a Network Scan,3
config classification: denial-of-service,Detection of a Denial of Service Attack,2
config classification: non-standard-protocol,Detection of a non-standard protocol or event,2
config classification: protocol-command-decode,Generic Protocol Command Decode,3
config classification: web-application-activity,access to a potentially vulnerable web application,2
config classification: web-application-attack,Web Application Attack,1
config classification: misc-activity,Misc activity,3
config classification: misc-attack,Misc Attack,2
config classification: icmp-event,Generic ICMP event,3
config classification: inappropriate-content,Inappropriate Content was Detected,1
config classification: policy-violation,Potential Corporate Privacy Violation,1
config classification: default-login-attempt,Attempt to login by a default username and password,2
config classification: targeted-activity,Targeted Malicious Activity was Detected,1
config classification: exploit-kit,Exploit Kit Activity Detected,1
config classification: external-ip-check,Device Retrieving External IP Address Detected,2
config classification: domain-c2,Domain Observed Used for C2 Detected,1
config classification: pup-activity,Possibly Unwanted Program Detected,2
config classification: credential-theft,Successful Credential Theft Detected,1
config classification: social-engineering,Possible Social Engineering Attempted,2
config classification: coin-mining,Crypto Currency Mining Activity Detected,2
config classification: command-and-control,Malware Command and Control Activity Detected,1
`

// sourceFile calls f for each rules or classification file in a download,
// which is a tar.gz or a single rules file.
func sourceFile(b []byte, f func(name string, r io.Reader) error) error {
	if !bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
		return f("local.rules", bytes.NewReader(b))
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	// Bounded, so a small file cannot unpack into all of the memory.
	limited := &io.LimitedReader{R: z, N: maxUnpacked}
	t := tar.NewReader(limited)
	for n := 0; ; n++ {
		h, err := t.Next()
		if errors.Is(err, io.EOF) && limited.N > 0 {
			return nil
		} else if limited.N <= 0 {
			return errors.New("the list is too large")
		} else if errors.Is(err, tar.ErrHeader) && n == 0 {
			return errors.New("the file is not a .tar.gz")
		} else if err != nil {
			return err
		}
		name := path.Base(h.Name)
		if h.Typeflag == tar.TypeReg && (strings.HasSuffix(name, ".rules") || name == "classification.config") {
			if err := f(name, t); err != nil {
				return err
			}
		}
	}
}

func scan(r io.Reader, f func(line string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 4<<20)
	joined := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if s, more := strings.CutSuffix(line, `\`); more && !strings.HasPrefix(line, "#") {
			joined += s
			continue
		}
		f(joined + line)
		joined = ""
	}
	return sc.Err()
}

// rule is one signature.
type rule struct {
	action, rest string
	id           string
	severity     api.IpsSeverity
	quiet        bool // only sets a mark for other signatures
}

func parseRule(line string, priorities map[string]int) (rule, bool) {
	m := actionRE.FindStringSubmatch(line)
	if m == nil || luaRE.MatchString(line) {
		return rule{}, false
	}
	id := sidRE.FindStringSubmatch(line)
	if id == nil {
		return rule{}, false
	}
	r := rule{action: m[1], rest: m[2], id: id[1], quiet: quietRE.MatchString(line)}
	named, priority := "", 3
	if s := severityRE.FindStringSubmatch(line); s != nil {
		named = s[1]
	}
	if s := classRE.FindStringSubmatch(line); s != nil {
		priority = priorities[s[1]]
	}
	if s := priorityRE.FindStringSubmatch(line); s != nil {
		priority, _ = strconv.Atoi(s[1])
	}
	r.severity = traffic.Severity(named, priority)
	return r, true
}

// decide returns what the engine for mode does when it finds r, or nothing
// when it should not look for it.
func decide(r rule, mode api.IpsMode, s api.Ips, exceptions map[string]api.IpsExceptionAction) string {
	x, special := exceptions[r.id]
	switch {
	case x == api.IpsExceptionActionIgnore && special:
		return ""
	case r.action == "pass":
		return "pass"
	case mode == api.IpsModeDetect, r.quiet, x == api.IpsExceptionActionDetect:
		// Stopping traffic because of a quiet signature would leave no trace.
		return "alert"
	case x == api.IpsExceptionActionBlock, r.action != "alert":
		return "drop"
	}
	limit := slices.Index(model.IpsSeverities, api.IpsSeverity(*s.BlockSeverity))
	if slices.Index(model.IpsSeverities, r.severity) <= limit {
		return "drop"
	}
	return "alert"
}

// built has the files for the engines, and how much is in them.
type built struct {
	classes  string
	rules    map[api.IpsMode]*bytes.Buffer
	blocking map[api.IpsMode]int
	count    map[string]int // signatures by source
}

// build joins the downloads of all sources. The first source wins when two
// have the same signature.
func build(s api.Ips, modes []api.IpsMode, download func(source string) ([]byte, error)) (built, error) {
	out := built{classes: classes, rules: map[api.IpsMode]*bytes.Buffer{}, blocking: map[api.IpsMode]int{}, count: map[string]int{}}
	for _, m := range modes {
		out.rules[m] = &bytes.Buffer{}
	}
	priorities := map[string]int{}
	class := func(line string) bool {
		m := classDefRE.FindStringSubmatch(line)
		if m == nil {
			return false
		}
		if _, known := priorities[m[1]]; known {
			return false
		}
		priorities[m[1]], _ = strconv.Atoi(m[2])
		return true
	}
	_ = scan(strings.NewReader(classes), func(l string) { class(l) })
	exceptions := map[string]api.IpsExceptionAction{}
	for _, x := range *s.Exceptions {
		exceptions[x.Signature] = x.Action
	}
	seen := map[string]bool{}
	for _, src := range *s.Sources {
		b, err := download(src.Name)
		if err != nil {
			return out, err
		}
		if b == nil {
			continue // not there yet
		}
		err = sourceFile(b, func(name string, r io.Reader) error {
			if name == "classification.config" {
				return scan(r, func(l string) {
					if class(l) {
						out.classes += l + "\n"
					}
				})
			}
			return nil
		})
		if err != nil {
			return out, fmt.Errorf("%s: %w", src.Name, err)
		}
		err = sourceFile(b, func(name string, r io.Reader) error {
			if name == "classification.config" {
				return nil
			}
			return scan(r, func(l string) {
				x, ok := parseRule(l, priorities)
				if !ok || seen[x.id] {
					return
				}
				seen[x.id] = true
				out.count[src.Name]++
				for _, m := range modes {
					if a := decide(x, m, s, exceptions); a != "" {
						fmt.Fprintf(out.rules[m], "%s %s\n", a, x.rest)
						if a == "drop" {
							out.blocking[m]++
						}
					}
				}
			})
		})
		if err != nil {
			return out, fmt.Errorf("%s: %w", src.Name, err)
		}
	}
	return out, nil
}
