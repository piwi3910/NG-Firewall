package front

import (
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	all := []string{Emails, Cards, Accounts, Keys}
	key := "sk-" + strings.Repeat("a1", 12)
	for in, want := range map[string]string{
		`{"a": "ann@example.com and bob@example.com, ann@example.com"}`:          `{"a": "[email 1] and [email 2], [email 1]"}`,
		`{"a":"card 4111 1111 1111 1111."}`:                                      `{"a":"card [card 1]."}`,
		`{"a":"3782-822463-10005 5555555555554444"}`:                             `{"a":"[card 1] [card 2]"}`,
		`{"a":"4111 1111 1111 1112"}`:                                            `{"a":"4111 1111 1111 1112"}`, // wrong check digit
		`{"a":"pay DE89 3704 0044 0532 0130 00 now"}`:                            `{"a":"pay [account 1] now"}`,
		`{"a":"BE68 5390 0754 7034 EUR, git@example.com:a.git"}`:                 `{"a":"[account 1] EUR, git@example.com:a.git"}`,
		`{"a":"NL91ABNA0417164300"}`:                                             `{"a":"[account 1]"}`,
		`{"a":"NL92ABNA0417164300"}`:                                             `{"a":"NL92ABNA0417164300"}`,
		`{"a":"` + key + `"}`:                                                    `{"a":"[key 1]"}`,
		`{"a":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\nx"}`: `{"a":"[key 1]\nx"}`,
		// Arguments of a tool are JSON inside of a text.
		`{"arguments":"{\"to\":\"ann@example.com\"}"}`: `{"arguments":"{\"to\":\"[email 1]\"}"}`,
		// Only what changes is written again.
		`{ "n": 1.50, "u":"\u00e9<", "l": ["x\u0040example.com", {"b":"<ann@example.com>"}] }`: `{ "n": 1.50, "u":"\u00e9<", "l": ["[email 1]", {"b":"<[email 2]>"}] }`,
		`{"thinking":"a@example.com","signature":"s","text":"a@example.com"}`:                  `{"thinking":"a@example.com","signature":"s","text":"[email 1]"}`,
		`{"thinking":{"note":"a@example.com"}}`:                                                `{"thinking":{"note":"[email 1]"}}`,
		`{"thinking":1,"x":["a@example.com"]}`:                                                 `{"thinking":1,"x":["[email 1]"]}`,
		`{"model":"claude@20260101","v":"git@host"}`:                                           `{"model":"claude@20260101","v":"git@host"}`,
	} {
		got, err := Mask([]byte(in), all)
		if err != nil || string(got) != want {
			t.Errorf("%s\n got %s %v\nwant %s", in, got, err, want)
		}
	}
	if got, _ := Mask([]byte(`{"a":"ann@example.com `+key+`"}`), []string{Keys}); string(got) != `{"a":"ann@example.com [key 1]"}` {
		t.Error(string(got))
	}
	if _, err := Mask([]byte(`{"a":"x`), all); err == nil {
		t.Error("broken JSON")
	}
}
