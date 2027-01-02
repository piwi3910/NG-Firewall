package render

import "testing"

func TestOffloadIPsec(t *testing.T) {
	tunnel := IPsecDir + "/" + IPsecPrefix + "office.conf"
	f := map[string]File{tunnel: {Content: "  x {\n    esp_proposals = aes256gcm16\n    if_id_in = 7\n  }\n"}, "/etc/other": {Content: "esp_proposals = a\n"}}
	OffloadIPsec(f)
	if want := "  x {\n    esp_proposals = aes256gcm16\n    hw_offload = auto\n    if_id_in = 7\n  }\n"; f[tunnel].Content != want {
		t.Errorf("got %s", f[tunnel].Content)
	}
	if f["/etc/other"].Content != "esp_proposals = a\n" {
		t.Error("changed a file of something else")
	}
}
