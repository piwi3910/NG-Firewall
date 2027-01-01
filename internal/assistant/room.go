package assistant

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// A service has two limits: how much one answer may hold, and how much the
// conversation and the answer hold together (the context window). The firewall
// sets neither. So when one is reached, the assistant goes on in smaller
// steps, and leaves out what it read earlier when the conversation is full.

const (
	maxCuts = 3 // answers in a row that the service cut off
	goOn    = "The service cut off your last message because of its length, and functions called in it did not run. Go on from there without repeating it. Think briefly, and call one function at a time."
	gone    = "(left out to make room, call the function again if you still need this)"
)

// How services say that a conversation does not fit.
var aboutRoom = regexp.MustCompile(`(?i)context.{0,20}(length|window|size)|(prompt|input).{0,20}too long|too many tokens`)

// makeRoom leaves out the results of functions that the model read before its
// last step. If that was done already, it shortens the results of the last
// step. It reports whether anything became shorter.
func makeRoom(history []message) bool {
	last := 0
	for i, x := range history {
		if len(x.Calls) > 0 {
			last = i
		}
	}
	less := false
	shorten := func(part []message, short func(string) string) {
		for i := range part {
			if s, ok := part[i].Content.(string); ok && part[i].Role == "tool" {
				if x := short(s); len(x) < len(s) {
					part[i].Content, less = x, true
				}
			}
		}
	}
	shorten(history[:last], func(string) string { return gone })
	if !less {
		shorten(history[last:], func(s string) string {
			if len(s) < 4000 {
				return s
			}
			return strings.ToValidUTF8(s[:len(s)/2], "") + "\n(cut off here, ask for a smaller part)"
		})
	}
	return less
}

// window asks how many tokens a conversation with the model may have. Many
// services do not tell, then it is 0.
func (s *service) window(ctx context.Context, name string) int {
	b, err := s.once(ctx, http.MethodGet, "/models", nil)
	if err != nil {
		return 0
	}
	var x struct {
		Data []struct {
			ID      string
			VLLM    int `json:"max_model_len"`
			Context int `json:"context_length"`
			Window  int `json:"context_window"`
		}
	}
	_ = json.Unmarshal(b, &x)
	for _, m := range x.Data {
		if m.ID == name {
			return max(m.VLLM, m.Context, m.Window)
		}
	}
	return 0
}

// cutOff says which limit of the service ended the answers.
func cutOff(a answer, window int) error {
	text := fmt.Sprintf("The service keeps cutting off the answer, the last time after %d tokens, with %d tokens read before. The firewall sets no such limit. ", a.wrote, a.size-a.wrote)
	if window > 0 {
		text += fmt.Sprintf("The service runs this model with room for %d tokens in all, which can be less than the model itself can do. ", window)
	}
	return stopped(text + "Raise the limit in the service, or ask for less at once. In vLLM these are --max-model-len for everything, and max_new_tokens in the generation settings for one answer.")
}
