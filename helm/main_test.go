package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"strings"
	"testing"
)

func archive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for n, s := range files {
		if err := w.WriteHeader(&tar.Header{Name: "web/" + n, Mode: 0o644, Size: int64(len(s))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func ask(t *testing.T, q request) (answer, error) {
	t.Helper()
	q.KubeVersion = "v1.36.8"
	b, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	return run(bytes.NewReader(b), t.TempDir())
}

func TestRun(t *testing.T) {
	c := archive(t, map[string]string{
		"Chart.yaml":          "apiVersion: v2\nname: web\nversion: 1.2.3\nkubeVersion: '>=1.30.0'\n",
		"values.yaml":         "port: 80\n",
		"templates/svc.yaml":  "kind: Service\nmetadata: {name: '{{ .Release.Name }}'}\nspec: {ports: [{port: {{ .Values.port }}}]}\n",
		"templates/hook.yaml": "kind: Job\nmetadata:\n  name: first\n  annotations: {helm.sh/hook: pre-install}\n",
	})
	a, err := ask(t, request{Archive: c, Name: "shop", Values: "port: 8080"})
	if err != nil || a.Name != "shop" || a.Version != "1.2.3" || !strings.Contains(a.Text, "{name: 'shop'}") || !strings.Contains(a.Text, "8080") || !strings.Contains(a.Text, "kind: Job") {
		t.Errorf("%+v %v", a, err)
	}
	if a, err := ask(t, request{Archive: c}); err != nil || a.Name != "web" {
		t.Errorf("without a name: %+v %v", a, err)
	}
	for want, q := range map[string]request{
		"not in YAML":       {Archive: c, Values: "a: [\n"},
		"no chart":          {Archive: []byte("x")},
		"name a chart":      {},
		"Name the repo":     {Chart: "web"},
		"is not an address": {Chart: "file:///etc/passwd"},
		"a name such":       {Chart: "../web", Repository: "https://example.com"},
		"complete":          {Chart: "oci://example.com/web", Repository: "https://example.com"},
	} {
		if _, err := ask(t, q); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}

func TestQuery(t *testing.T) {
	if s := queryRE.ReplaceAllString(`Get "https://a.example/x?se=1&sig=abc": no`, ""); s != `Get "https://a.example/x": no` {
		t.Error(s)
	}
}
