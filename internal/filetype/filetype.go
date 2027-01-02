// Package filetype tells what a file really is from how it begins, and whether
// that is on a list of file extensions.
package filetype

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"io"
	"mime"
	"net/http"
	"path"
	"slices"
	"strings"
)

// Enough is how much of the beginning of a file tells all that can be told.
const Enough = 8 << 10

// Kind is what the content of a file says. Without extensions, it says nothing.
type Kind struct {
	// Extensions are those that files with this content have. The first one is
	// the usual one.
	Extensions []string
	// Exact says that the first one is right whatever the name says, and not only
	// one of several that look the same.
	Exact bool
	// Page is for HTML, which servers send for addresses that look like a file.
	Page bool
}

func is(ext string) Kind         { return Kind{Extensions: []string{ext}, Exact: true} }
func oneOf(exts ...string) Kind  { return Kind{Extensions: exts} }
func (k Kind) known() bool       { return len(k.Extensions) > 0 }
func (k Kind) has(e string) bool { return slices.Contains(k.Extensions, e) }

// signatures are for formats that one look at the beginning tells. The first
// that fits counts.
var signatures = []struct {
	at   int
	with string
	kind Kind
}{
	{0, "\x7fELF", oneOf("elf", "so", "bin", "run", "appimage", "o", "ko")},
	{0, "\xfe\xed\xfa\xce", oneOf("macho", "dylib", "bin")}, {0, "\xfe\xed\xfa\xcf", oneOf("macho", "dylib", "bin")},
	{0, "\xce\xfa\xed\xfe", oneOf("macho", "dylib", "bin")}, {0, "\xcf\xfa\xed\xfe", oneOf("macho", "dylib", "bin")},
	{0, "dex\n03", is("dex")},
	{0, "Rar!\x1a\x07", oneOf("rar", "cbr")}, {0, "7z\xbc\xaf\x27\x1c", oneOf("7z", "cb7")},
	{0, "\x1f\x8b\x08", oneOf("gz", "tgz", "tar.gz", "svgz", "emz")}, {0, "BZh", oneOf("bz2", "tbz2", "tar.bz2", "tbz")},
	{0, "\xfd7zXZ\x00", oneOf("xz", "txz", "tar.xz")}, {0, "\x28\xb5\x2f\xfd", oneOf("zst", "tar.zst")}, {0, "LZIP", is("lz")},
	{0, "MSCF", oneOf("cab", "msu")}, {257, "ustar", oneOf("tar", "ova")}, {0, "!<arch>\ndebian", is("deb")}, {0, "\xed\xab\xee\xdb", is("rpm")},
	{0, "xar!", oneOf("pkg", "xar", "xip")}, {0, "Cr24", is("crx")},
	{0, "%PDF-", oneOf("pdf", "ai")}, {0, "{\\rtf", oneOf("rtf", "doc")}, {0, "ITSF\x03", is("chm")}, {0, "\x4c\x00\x00\x00\x01\x14\x02\x00", is("lnk")},
	{0, "QFI\xfb", is("qcow2")}, {0, "KDMV", is("vmdk")}, {0, "vhdxfile", is("vhdx")}, {0, "conectix", oneOf("vhd", "vpc")}, {0, "MSWIM\x00\x00\x00", oneOf("wim", "esd")},
	{0, "\xff\xd8\xff", oneOf("jpg", "jpeg", "jfif", "jpe")}, {0, "\x89PNG\r\n\x1a\n", oneOf("png", "apng")}, {0, "GIF87a", is("gif")}, {0, "GIF89a", is("gif")},
	{0, "II*\x00", oneOf("tif", "tiff", "dng", "nef", "arw", "cr2")}, {0, "MM\x00*", oneOf("tif", "tiff", "dng", "nef")},
	{0, "8BPS\x00", oneOf("psd", "psb")}, {0, "\x00\x00\x01\x00", is("ico")},
	{0, "ID3", oneOf("mp3")}, {0, "fLaC", is("flac")}, {0, "MThd", oneOf("mid", "midi")}, {0, "#!AMR", is("amr")},
	{0, "\x30\x26\xb2\x75\x8e\x66\xcf\x11", oneOf("wmv", "wma", "asf")}, {0, "FLV\x01", is("flv")}, {0, "\x00\x00\x01\xba", oneOf("mpg", "mpeg", "vob")},
	{0, "\x00\x00\x01\xb3", oneOf("mpg", "mpeg", "m2v")},
	{0, "\x1aE\xdf\xa3", oneOf("mkv", "webm", "mka", "mk3d")}, {0, "OggS", oneOf("ogg", "ogv", "oga", "opus", "spx")},
	{0, "d8:announce", is("torrent")}, {0, "d10:created by", is("torrent")}, {0, "d13:announce-list", is("torrent")}, {0, "d4:info", is("torrent")},
}

// brands are the kinds of files in the container of MP4.
var brands = map[string]Kind{
	"qt  ": oneOf("mov", "qt"), "M4A ": oneOf("m4a", "m4b"), "M4B ": oneOf("m4b", "m4a"), "heic": oneOf("heic", "heif"), "heix": oneOf("heic", "heif"),
	"mif1": oneOf("heif", "heic", "avif"), "avif": is("avif"), "avis": is("avif"), "crx ": is("cr3"),
}

// zipped are formats that are a ZIP archive inside without a mark that always
// comes first. Their name is believed.
var zipped = []string{"apk", "apks", "xapk", "aab", "ipa", "aar", "jar", "war", "ear", "vsix", "xpi", "whl", "nupkg", "kmz", "cbz", "epub", "zipx", "appx", "msix", "3mf", "usdz", "sketch", "potx", "ppsx", "dotx", "xltx", "vsdx", "odt", "ods", "odp", "odg"}

// Detect tells what a file is by its beginning.
func Detect(b []byte) Kind {
	at := func(i int, s string) bool { return len(b) >= i+len(s) && string(b[i:i+len(s)]) == s }
	switch {
	case at(0, "MZ"):
		return windows(b)
	case at(0, "PK\x03\x04"):
		return archive(b)
	case at(0, "PK\x05\x06"): // an empty one
		return is("zip")
	case at(0, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
		return oneOf("doc", "xls", "ppt", "msi", "msg", "dot", "xlt", "pot", "pps", "xla", "msp", "mst", "vsd", "pub", "mpp", "wps")
	case at(0, "\xca\xfe\xba\xbe") && len(b) >= 8:
		if binary.BigEndian.Uint32(b[4:]) < 40 { // how many parts, and not the version of Java
			return oneOf("macho", "dylib", "bin")
		}
		return is("class")
	case at(4, "ftyp") && len(b) >= 12:
		if k, ok := brands[string(b[8:12])]; ok {
			return k
		}
		return oneOf("mp4", "m4v", "m4s", "3gp", "3g2", "f4v", "mov", "m4a")
	case at(4, "styp"), at(4, "moof"), at(4, "sidx"): // a later piece of a film
		return oneOf("m4s", "mp4", "m4v", "m4a")
	case at(0, "RIFF") && len(b) >= 12:
		switch string(b[8:12]) {
		case "WAVE":
			return is("wav")
		case "AVI ":
			return is("avi")
		case "WEBP":
			return is("webp")
		}
	case at(0, "BM") && len(b) >= 10 && b[6]|b[7]|b[8]|b[9] == 0:
		return oneOf("bmp", "dib")
	case len(b) >= 2 && b[0] == 0xff && b[1]&0xf6 == 0xf0:
		return is("aac")
	case len(b) >= 4 && b[0] == 0xff && b[1]&0xe6 == 0xe2 && b[2]&0xf0 != 0xf0:
		return is("mp3")
	case len(b) > 376 && b[0] == 0x47 && b[188] == 0x47 && b[376] == 0x47:
		return is("m2ts") // browsers get films in such pieces, called .ts like the source code of TypeScript
	case at(0, "#!"):
		return script(b)
	}
	for _, s := range signatures {
		if at(s.at, s.with) {
			return s.kind
		}
	}
	if strings.HasPrefix(http.DetectContentType(b), "text/html") {
		return Kind{Page: true}
	}
	return Kind{}
}

// windows looks into a program for DOS or Windows.
func windows(b []byte) Kind {
	if len(b) < 64 {
		return oneOf("exe", "com", "dll")
	}
	at := int(binary.LittleEndian.Uint32(b[60:]))
	if at < 64 || at > len(b)-24 || string(b[at:at+4]) != "PE\x00\x00" {
		return oneOf("exe", "com", "dll")
	}
	if binary.LittleEndian.Uint16(b[at+22:])&0x2000 != 0 { // a library
		return oneOf("dll", "ocx", "cpl", "sys", "drv", "ax", "node", "pyd", "mui")
	}
	return is("exe")
}

// script reads which program runs a file of text.
func script(b []byte) Kind {
	line, _, _ := bytes.Cut(b, []byte("\n"))
	f := strings.Fields(strings.TrimPrefix(string(line), "#!"))
	if len(f) == 0 {
		return Kind{}
	}
	name := path.Base(f[0])
	if name == "env" {
		name = ""
		for _, x := range f[1:] {
			if !strings.HasPrefix(x, "-") && !strings.Contains(x, "=") {
				name = path.Base(x)
				break
			}
		}
	}
	switch name = strings.TrimRight(name, "0123456789."); name {
	case "python", "pypy":
		return oneOf("py", "pyw")
	case "perl":
		return oneOf("pl", "pm")
	case "ruby":
		return is("rb")
	case "node", "deno", "bun":
		return oneOf("js", "mjs", "cjs")
	case "pwsh", "powershell":
		return is("ps1")
	case "php":
		return is("php")
	}
	return oneOf("sh", "bash", "zsh", "ksh", "csh", "fish", "run", "command", "bin")
}

// archive tells a document or a program from other ZIP archives by the files in
// it, as far as they are at the beginning.
func archive(b []byte) Kind {
	plain := Kind{Extensions: append([]string{"zip"}, zipped...)}
	office := ""
	for range 64 {
		if len(b) < 30 || string(b[:4]) != "PK\x03\x04" {
			break
		}
		flags, method := binary.LittleEndian.Uint16(b[6:]), binary.LittleEndian.Uint16(b[8:])
		size, n, more := int(binary.LittleEndian.Uint32(b[18:])), int(binary.LittleEndian.Uint16(b[26:])), int(binary.LittleEndian.Uint16(b[28:]))
		if len(b) < 30+n {
			break
		}
		name, data := string(b[30:30+n]), b[min(30+n+more, len(b)):]
		switch first, _, _ := strings.Cut(name, "/"); {
		case name == "mimetype":
			for kind, ext := range map[string]string{"opendocument.text": "odt", "opendocument.spreadsheet": "ods", "opendocument.presentation": "odp", "opendocument.graphics": "odg", "epub+zip": "epub"} {
				if bytes.Contains(data[:min(len(data), 100)], []byte(kind)) {
					return Kind{Extensions: []string{ext, "ott", "ots", "otp"}}
				}
			}
		case name == "AndroidManifest.xml", name == "classes.dex":
			return oneOf("apk", "aab", "aar", "apks", "xapk")
		case name == "META-INF/MANIFEST.MF":
			return oneOf("jar", "war", "ear", "apk", "aar", "xpi")
		case first == "Payload":
			return oneOf("ipa", "zip")
		case name == "[Content_Types].xml":
			if k := contentTypes(data, method); k.known() {
				return k
			}
			office = "docx"
		case name == "_rels/.rels", first == "docProps" && office == "", first == "customXml":
			if office == "" {
				office = "docx"
			}
		case first == "word":
			return officeFile("docx")
		case first == "xl":
			return officeFile("xlsx")
		case first == "ppt":
			return officeFile("pptx")
		}
		if flags&8 != 0 && size == 0 { // the size follows the data, so the next file is somewhere after it
			i := bytes.Index(data, []byte("PK\x03\x04"))
			if i < 0 {
				break
			}
			b = data[i:]
			continue
		}
		if size < 0 || size > len(data) {
			break
		}
		b = data[size:]
	}
	if office != "" {
		return Kind{Extensions: []string{"docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "xlsb", "dotx", "dotm", "xltx", "xltm", "xlam", "potx", "potm", "ppsx", "ppsm", "ppam", "vsdx", "nupkg", "vsix", "3mf", "appx", "msix"}}
	}
	return plain
}

var officeFamilies = map[string][]string{
	"docx": {"docx", "docm", "dotx", "dotm"},
	"xlsx": {"xlsx", "xlsm", "xlsb", "xltx", "xltm", "xlam"},
	"pptx": {"pptx", "pptm", "ppsx", "ppsm", "potx", "potm", "ppam"},
}

func officeFile(ext string) Kind { return Kind{Extensions: officeFamilies[ext]} }

// contentTypes reads in the list of parts of an Office document what it is, and
// whether it has macros.
func contentTypes(data []byte, method uint16) Kind {
	if method == 8 {
		r := flate.NewReader(bytes.NewReader(data))
		data, _ = io.ReadAll(io.LimitReader(r, 64<<10)) // an error only says that it goes on
	}
	text := strings.ToLower(string(data))
	for _, x := range []struct{ word, plain, macro string }{{"wordprocessingml", "docx", "docm"}, {"spreadsheetml", "xlsx", "xlsm"}, {"presentationml", "pptx", "pptm"}} {
		macro := strings.Contains(text, map[string]string{"docx": "ms-word.", "xlsx": "ms-excel.", "pptx": "ms-powerpoint."}[x.plain])
		if !macro && !strings.Contains(text, x.word) {
			continue
		}
		if macro && (strings.Contains(text, "macroenabled") || strings.Contains(text, "vbaproject") || strings.Contains(text, "sheet.binary")) {
			return is(x.macro)
		}
		return officeFile(x.plain)
	}
	return Kind{}
}

// List is a set of extensions.
type List []string

// Extension returns the one of a name that the list has, or nothing. A name can
// have two, such as tar.gz.
func (l List) Extension(name string) string {
	name = strings.ToLower(strings.TrimRight(name, ". "))
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	for {
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return ""
		}
		if name = name[i+1:]; slices.Contains(l, name) {
			return name
		}
	}
}

func last(name string) string {
	return strings.ToLower(strings.TrimPrefix(path.Ext(strings.TrimRight(name, ". ")), "."))
}

// Blocks returns the extension for which a file is on the list, by its name or
// by what it is, or nothing. Where its content is not known, head is empty.
func (l List) Blocks(name string, head []byte) string {
	if len(l) == 0 {
		return ""
	}
	k := Detect(head)
	if e := l.Extension(name); e != "" && !(k.Page && e != "htm" && e != "html" && e != "hta" && e != "mht" && e != "mhtml" && e != "xhtml") {
		return e
	}
	return l.content(k, name)
}

func (l List) content(k Kind, name string) string {
	switch {
	case !k.known():
		return ""
	case k.Exact:
		if slices.Contains(l, k.Extensions[0]) {
			return k.Extensions[0]
		}
		return ""
	case k.has(last(name)):
		return "" // the name tells which one of them it is, and that is not on the list
	}
	// Nothing tells which one it is, so each of them counts.
	for _, e := range k.Extensions {
		if slices.Contains(l, e) {
			return e
		}
	}
	return ""
}

// Is reports whether a file certainly is on the list. It is for lists of what to
// trust: the name of a file whose content says something else does not count.
func (l List) Is(name string, head []byte) bool {
	k := Detect(head)
	e := l.Extension(name)
	switch {
	case len(l) == 0 || k.Page:
		return false
	case !k.known():
		return e != ""
	case k.Exact:
		return slices.Contains(l, k.Extensions[0])
	case k.has(last(name)):
		return e != ""
	}
	return !slices.ContainsFunc(k.Extensions, func(x string) bool { return !slices.Contains(l, x) })
}

// Head collects the beginning of a file on its way.
type Head struct {
	packed bool // with gzip, on the way
	dark   bool // with something else, so nothing shows
	b      []byte
}

// NewHead begins with a file that comes with this Content-Encoding.
func NewHead(encoding string) *Head {
	h := &Head{}
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
	case "gzip", "x-gzip":
		h.packed = true
	default:
		h.dark = true
	}
	return h
}

// Add takes the next piece, and reports whether there is enough to tell.
func (h *Head) Add(b []byte) bool {
	if h.dark {
		return true
	}
	h.b = append(h.b, b[:min(len(b), Enough-len(h.b))]...)
	if len(h.b) >= Enough {
		return true
	}
	b = h.Bytes()
	switch {
	case len(b) < 12:
		return false
	case string(b[:2]) == "MZ":
		if len(b) < 64 {
			return false
		}
		at := int(binary.LittleEndian.Uint32(b[60:]))
		return at < 0 || at > Enough || len(b) >= at+24
	case string(b[:2]) == "PK":
		return false
	case Detect(b).known():
		return true
	}
	return len(b) >= 512
}

// Bytes returns what there is, as the client gets it in the end.
func (h *Head) Bytes() []byte {
	switch {
	case h.dark:
		return nil
	case !h.packed:
		return h.b
	}
	r, err := gzip.NewReader(bytes.NewReader(h.b))
	if err != nil {
		return nil
	}
	out := make([]byte, Enough)
	n, _ := io.ReadFull(r, out)
	return out[:n]
}

// Name is what a file is called that a server sends: what it says itself, or
// else the last part of the address.
func Name(h http.Header, where string) string {
	for _, v := range h.Values("Content-Disposition") {
		if _, more, err := mime.ParseMediaType(v); err == nil && more["filename"] != "" {
			return more["filename"]
		}
	}
	return path.Base(where)
}

// Starts reports whether an answer has the beginning of a file, and not a later
// part of it.
func Starts(h http.Header) bool {
	v := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(h.Get("Content-Range")), "bytes"))
	return v == "" || strings.HasPrefix(v, "0-")
}
