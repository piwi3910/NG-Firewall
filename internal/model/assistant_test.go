package model

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestServiceOfTheAssistant(t *testing.T) {
	for u, want := range map[string]bool{
		"https://api.openai.com/v1": true, "http://127.0.0.1:4000/v1": true, "http://192.168.1.20:11434/v1": true, "http://[fd00::2]/v1": true,
		"http://api.openai.com/v1": false, "http://nas.lan:11434/v1": false, "http://8.8.8.8/v1": false, "https://me:x@a.example": false, "file:///etc": false,
		"https://a.example/v1?x=1": false,
	} {
		if SafeService(u) != want {
			t.Errorf("%s: %v", u, !want)
		}
	}
}

// Before, only the service of Anthropic was possible.
func TestAssistantOfAnEarlierVersion(t *testing.T) {
	for _, x := range []struct{ key, url, model, wantURL, wantModel string }{
		{"sk-ant-1", "", "", "https://api.anthropic.com/v1", "claude-opus-5-6"},
		{"sk-ant-1", "", "claude-haiku-5-5", "https://api.anthropic.com/v1", "claude-haiku-5-5"},
		{"sk-ant-1", "https://gateway.example", "a", "https://gateway.example", "a"},
		{"sk-other", "", "", "", ""},
	} {
		c := Config{Assistant: &api.Assistant{Enabled: Ptr(true), ApiKey: &x.key, Url: &x.url, Model: &x.model}}
		for range 2 {
			Modernize(&c)
		}
		if a := c.Assistant; *a.Url != x.wantURL || *a.Model != x.wantModel {
			t.Errorf("%+v became %s %s", x, *a.Url, *a.Model)
		}
	}
}
