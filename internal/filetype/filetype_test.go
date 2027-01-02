package filetype

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"net/http"
	"testing"
)

func pe(flags uint16) []byte {
	b := make([]byte, 600)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[60:], 128)
	copy(b[128:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[150:], flags)
	return b
}

func zipped1(t *testing.T, files ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i := 0; i < len(files); i += 2 {
		w, err := z.Create(files[i])
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(files[i+1]))
	}
	_ = z.Close()
	return b.Bytes()
}

func TestBlocks(t *testing.T) {
	const macro = `<Types><Override ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>`
	const word = `<Types><Override ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`
	ole := []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1........")
	plain := zipped1(t, "a.txt", "hello")
	for _, x := range []struct {
		list List
		name string
		head []byte
		want string
	}{
		{List{"exe"}, "setup.exe", nil, "exe"},
		{List{"exe"}, "Setup.EXE. ", nil, "exe"},
		{List{"exe"}, "report.exe.pdf", nil, ""},
		{List{"tar.gz"}, "a.tar.gz", nil, "tar.gz"},
		{List{"gz"}, "a.tar.gz", nil, "gz"},
		{List{"exe"}, "exe", nil, ""},
		{List{"exe"}, "holiday.jpg", pe(0), "exe"},
		{List{"exe"}, "library.dll", pe(0), "exe"},   // a program with another name
		{List{"exe"}, "library.dll", pe(0x2000), ""}, // really a library
		{List{"dll"}, "holiday.jpg", pe(0x2000), "dll"},
		{List{"exe"}, "holiday.jpg", []byte("\xff\xd8\xff\xe0 a picture"), ""},
		{List{"jpg"}, "holiday.txt", []byte("\xff\xd8\xff\xe0 a picture"), "jpg"},
		{List{"zip"}, "a.pdf", plain, "zip"},
		{List{"zip"}, "a.docx", zipped1(t, "[Content_Types].xml", word, "word/document.xml", ""), ""},
		{List{"zip"}, "app.apk", plain, ""},
		{List{"docm"}, "a.docx", zipped1(t, "[Content_Types].xml", macro), "docm"},
		{List{"docm"}, "a.docx", zipped1(t, "[Content_Types].xml", word), ""},
		{List{"xlsm"}, "a.xlsx", zipped1(t, "_rels/.rels", "x", "xl/workbook.xml", "x"), ""},
		{List{"apk"}, "a.zip", zipped1(t, "AndroidManifest.xml", "x"), "apk"},
		{List{"msi"}, "a.doc", ole, ""},
		{List{"msi"}, "a.txt", ole, "msi"},
		{List{"sh"}, "a.txt", []byte("#!/usr/bin/env -S bash -e\n"), "sh"},
		{List{"py"}, "a", []byte("#!/usr/bin/python3.12\n"), "py"},
		{List{"exe"}, "a.exe", []byte("<!DOCTYPE html><html>a page about it"), ""},
		{List{"html"}, "a.html", []byte("<!DOCTYPE html><html>"), "html"},
		{List{"exe"}, "a.exe", []byte("just text"), "exe"},
		{nil, "a.exe", pe(0), ""},
	} {
		if got := x.list.Blocks(x.name, x.head); got != x.want {
			t.Errorf("%v, %s (%.12q): got %q instead of %q", x.list, x.name, x.head, got, x.want)
		}
	}
}

// What is trusted by its type has to be that, and not only be called so.
func TestIs(t *testing.T) {
	images := List{"iso", "jpg", "jpeg", "jfif", "jpe"}
	for _, x := range []struct {
		name string
		head []byte
		want bool
	}{
		{"a.iso", make([]byte, 600), true},
		{"a.iso", pe(0), false},
		{"a.bin", []byte("\xff\xd8\xff\xe0"), true},
		{"a.iso", []byte("<html>"), false},
		{"a.txt", nil, false},
	} {
		if got := images.Is(x.name, x.head); got != x.want {
			t.Errorf("%s (%.10q): %v", x.name, x.head, got)
		}
	}
}

func TestHead(t *testing.T) {
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	_, _ = z.Write(append(pe(0), make([]byte, 50000)...))
	_ = z.Close()
	for encoding, b := range map[string][]byte{"": pe(0), "gzip": packed.Bytes()} {
		h := NewHead(encoding)
		for i := range b {
			if h.Add(b[i : i+1]) {
				break
			}
		}
		if got := (List{"exe"}).Blocks("x", h.Bytes()); got != "exe" {
			t.Errorf("%q: got %q after %d bytes", encoding, got, len(h.b))
		}
	}
	if h := NewHead("br"); !h.Add([]byte("MZ")) || h.Bytes() != nil {
		t.Error("looks into what it cannot read")
	}
	if h := NewHead(""); h.Add([]byte("MZ")) || h.Add([]byte("x")) || !h.Add(bytes.Repeat([]byte("x"), Enough)) {
		t.Error("does not wait for enough")
	}
}

// Every beginning of a file, whatever it is, has to be read without a fault.
func FuzzDetect(f *testing.F) {
	f.Add(pe(0))
	f.Add([]byte("PK\x03\x04\x14\x00\x08\x00\x08\x00aaaaaaaa\xff\xff\xff\xff\xff\xff\xff\xff\x13\x00\x00\x00[Content_Types].xml"))
	f.Fuzz(func(t *testing.T, b []byte) {
		Detect(b)
		NewHead("gzip").Add(b)
		NewHead("").Add(b)
	})
}

func TestName(t *testing.T) {
	h := http.Header{"Content-Disposition": {`attachment; filename="Setup.EXE"`}}
	if got := Name(h, "/get"); got != "Setup.EXE" {
		t.Error(got)
	}
	if got := Name(nil, "/a/b.zip"); got != "b.zip" {
		t.Error(got)
	}
	if !Starts(nil) || !Starts(http.Header{"Content-Range": {"bytes 0-9/100"}}) || Starts(http.Header{"Content-Range": {"bytes 10-19/100"}}) {
		t.Error("the beginning of a file")
	}
}
