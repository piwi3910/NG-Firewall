package incident

import (
	"hash/fnv"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxPatterns = 2000
	burstWindow = 10 * time.Minute
	leastBurst  = 20 // messages of one pattern in a window
	timesBurst  = 5  // as many as ever before in one
	// forgetPattern is after how long a message is news again.
	forgetPattern = 60 * 24 * time.Hour
	// learnLogs is how long every message is new, so none is news.
	learnLogs = 24 * time.Hour
)

// Pattern is a message of a service without what differs each time.
type Pattern struct {
	Part   string    `json:"part"`
	Text   string    `json:"text"`
	Last   time.Time `json:"last"`
	Most   int       `json:"most"` // in a window so far
	Window int64     `json:"window"`
	Count  int       `json:"count"` // in this window
	Told   bool      `json:"told,omitempty"`
}

// What differs from one message to the next: quoted text, addresses, paths, and
// any word with a digit. The order matters.
var differs = []struct {
	re *regexp.Regexp
	by string
}{
	{regexp.MustCompile(`"[^"]*"|'[^']*'`), "*"},
	{regexp.MustCompile(`\b[a-z]+://\S+`), "*"},
	{regexp.MustCompile(`(^|[\s=(\[])/[\w./@:-]+`), "$1*"},
	{regexp.MustCompile(`\b[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}\b`), "*"},
	{regexp.MustCompile(`\b[\w-]+(\.[\w-]+)+\b`), "*"},
	{regexp.MustCompile(`[\w:-]*\d[\w:.-]*`), "*"},
	{regexp.MustCompile(`\*(\W{0,2}\*)+`), "*"},
}

// template takes out of a message what differs each time.
func template(text string) string {
	if len(text) > 400 {
		text = text[:400]
	}
	for _, d := range differs {
		text = d.re.ReplaceAllString(text, d.by)
	}
	return strings.Join(strings.Fields(text), " ")
}

func keyOf(part, pattern string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(part + "\x00" + pattern))
	return strconv.FormatUint(h.Sum64(), 36)
}

// logs knows the warnings and errors that services write.
type logs struct {
	Since    time.Time           `json:"since"`
	Patterns map[string]*Pattern `json:"patterns"`
}

// see counts a message. It returns a signal when nobody saw such a one before, or
// when there are far more than ever.
func (l *logs) see(part, text string, bad bool, now time.Time) (s Signal, ok bool) {
	if l.Since.IsZero() {
		l.Since = now
	}
	if l.Patterns == nil {
		l.Patterns = map[string]*Pattern{}
	}
	t := template(text)
	key := keyOf(part, t)
	w := now.Unix() / int64(burstWindow/time.Second)
	p, known := l.Patterns[key]
	if !known {
		if len(l.Patterns) >= maxPatterns {
			l.forget(now)
		}
		if len(l.Patterns) >= maxPatterns {
			return s, false
		}
		p = &Pattern{Part: part, Text: t, Window: w}
		l.Patterns[key] = p
	}
	if p.Window != w {
		p.Most, p.Window, p.Count, p.Told = max(p.Most, p.Count), w, 0, false
	}
	p.Last = now
	p.Count++
	s = Signal{Time: now, Last: now, Source: fromLog, On: On(onService, part), Text: text, Count: 1, category: "service", Severity: weak}
	switch {
	case !known && bad && now.Sub(l.Since) >= learnLogs:
		s.Kind = "log-new"
		return s, true
	case !p.Told && p.Count >= max(leastBurst, timesBurst*p.Most) && now.Sub(l.Since) >= learnLogs:
		p.Told = true
		s.Kind, s.Severity = "log-burst", strong
		s.Value, s.Usual = float64(p.Count), float64(p.Most)
		return s, true
	}
	return s, false
}

// forget drops what was not written for long, and then the oldest.
func (l *logs) forget(now time.Time) {
	oldest := now
	for k, p := range l.Patterns {
		if now.Sub(p.Last) > forgetPattern {
			delete(l.Patterns, k)
		} else if p.Last.Before(oldest) {
			oldest = p.Last
		}
	}
	// A service that writes something else each time must not push out the others
	// for long, so a tenth goes at once.
	if limit := oldest.Add(now.Sub(oldest) / 10); len(l.Patterns) >= maxPatterns {
		for k, p := range l.Patterns {
			if !p.Last.After(limit) {
				delete(l.Patterns, k)
			}
		}
	}
}
