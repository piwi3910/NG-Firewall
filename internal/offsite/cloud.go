package offsite

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Where the services are. Tests replace them.
var (
	googleSignIn = "https://oauth2.googleapis.com"
	googleAPI    = "https://www.googleapis.com"

	microsoftSignIn = "https://login.microsoftonline.com"
	graph           = "https://graph.microsoft.com/v1.0"

	dropboxPage    = "https://www.dropbox.com/oauth2/authorize"
	dropboxAPI     = "https://api.dropboxapi.com"
	dropboxContent = "https://content.dropboxapi.com"
)

const (
	// Only the files that we made ourselves.
	googleScope    = "https://www.googleapis.com/auth/drive.file"
	microsoftScope = "Files.ReadWrite.AppFolder offline_access"

	googleFolder = "Kuvryn Guard"
	// The one of firewalls from before the product had its name. They go on with it.
	oldGoogleFolder = "NG Firewall"
)

// ---- Sign-in ----

// signIn waits for somebody with a browser. Google and Microsoft show a page where
// one enters our code (RFC 8628). Dropbox shows a code that one enters here.
type signIn struct {
	place    api.BackupPlace
	device   string
	verifier string
	expires  time.Time
	next     time.Time // when we may ask again
	interval time.Duration
}

func (s *signIn) fits(p api.BackupPlace) bool {
	return s != nil && s.place.Name == p.Name && model.SignInApp(s.place) == model.SignInApp(p)
}

type oauthAnswer struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`

	Device   string `json:"device_code"`
	Code     string `json:"user_code"`
	Address  string `json:"verification_uri"`
	Google   string `json:"verification_url"`
	Expires  int    `json:"expires_in"`
	Interval int    `json:"interval"`

	Error string `json:"error"`
	Text  string `json:"error_description"`
}

type oauthError struct{ code, text string }

func (e *oauthError) Error() string {
	switch e.code {
	case "invalid_grant":
		return "the sign-in is no longer valid. Sign in again"
	case "invalid_client", "unauthorized_client":
		return "the service does not accept the client ID or its secret, or the app is not of the right kind: " + e.text
	case "access_denied", "authorization_declined":
		return "the sign-in was refused"
	case "expired_token", "bad_verification_code":
		return "the code is not valid or no longer. Begin the sign-in again"
	case "admin_policy_enforced", "org_internal":
		return "your organization does not allow this app: " + e.text
	}
	return strings.TrimSuffix("the service answered "+e.code+": "+e.text, ": ")
}

func oauth(ctx context.Context, address string, form url.Values) (oauthAnswer, error) {
	var a oauthAnswer
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return a, err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c := client("")
	defer c.CloseIdleConnections()
	status, b, err := do(c, r)
	if status == 0 {
		return a, err
	}
	if json.Unmarshal(b, &a) != nil && err == nil {
		err = errors.New("the service gave an answer that is not understood")
	}
	if a.Error != "" {
		text, _, _ := strings.Cut(a.Text, "\n") // Microsoft adds numbers for its support
		return a, &oauthError{a.Error, strings.TrimSpace(text)}
	}
	return a, err
}

func tokenAddress(p api.BackupPlace) string {
	switch p.Type {
	case api.BackupPlaceTypeGoogleDrive:
		return googleSignIn + "/token"
	case api.BackupPlaceTypeOnedrive:
		return microsoft(p) + "/token"
	}
	return dropboxAPI + "/oauth2/token"
}

func microsoft(p api.BackupPlace) string {
	return microsoftSignIn + "/" + url.PathEscape(cmp.Or(model.Str(p.Tenant), "common")) + "/oauth2/v2.0"
}

// credentials starts a form with what names the app.
func credentials(p api.BackupPlace) url.Values {
	f := url.Values{"client_id": {model.Str(p.ClientId)}}
	if s := model.Str(p.ClientSecret); s != "" && p.Type == api.BackupPlaceTypeGoogleDrive {
		f.Set("client_secret", s)
	}
	return f
}

// StartSignIn begins the sign-in for p, whose settings can be a draft.
func (m *Manager) StartSignIn(ctx context.Context, p api.BackupPlace) (api.BackupSignIn, error) {
	if model.Str(p.ClientId) == "" {
		return api.BackupSignIn{}, errors.New("enter the client ID or app key first")
	}
	s := &signIn{place: p, interval: 5 * time.Second}
	out := api.BackupSignIn{}
	now := time.Now()
	scope, address := googleScope, googleSignIn+"/device/code"
	switch p.Type {
	case api.BackupPlaceTypeDropbox:
		s.verifier, s.expires = rand.Text()+rand.Text(), now.Add(15*time.Minute)
		h := sha256.Sum256([]byte(s.verifier))
		out.Address = dropboxPage + "?" + url.Values{
			"client_id": {model.Str(p.ClientId)}, "response_type": {"code"}, "token_access_type": {"offline"},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(h[:])}, "code_challenge_method": {"S256"},
		}.Encode()
		out.ReturnsCode = model.Ptr(true)
	case api.BackupPlaceTypeOnedrive:
		scope, address = microsoftScope, microsoft(p)+"/devicecode"
		fallthrough
	case api.BackupPlaceTypeGoogleDrive:
		a, err := oauth(ctx, address, url.Values{"client_id": {model.Str(p.ClientId)}, "scope": {scope}})
		if err != nil {
			return out, err
		}
		out.Address, out.Code = cmp.Or(a.Address, a.Google), &a.Code
		if !strings.HasPrefix(out.Address, "https://") || a.Device == "" || a.Code == "" {
			return out, errors.New("the service gave an answer that is not understood")
		}
		s.device, s.expires = a.Device, now.Add(time.Duration(a.Expires)*time.Second)
		if a.Interval > 0 {
			s.interval = time.Duration(a.Interval) * time.Second
		}
	default:
		return out, errors.New("this kind of place needs no sign-in with a browser")
	}
	out.Expires = s.expires
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.signIns == nil {
		m.signIns = map[string]*signIn{}
	}
	for id, old := range m.signIns {
		if now.After(old.expires) {
			delete(m.signIns, id)
		}
	}
	// Two people can sign in for one place at a time, so each has an own number.
	out.Id = rand.Text()
	m.signIns[out.Id] = s
	return out, nil
}

// FinishSignIn asks once whether the sign-in with this ID is complete. It returns the token to
// keep in the configuration, or nothing while somebody is still busy.
func (m *Manager) FinishSignIn(ctx context.Context, p api.BackupPlace, id, code string) (string, error) {
	now := time.Now()
	m.mu.Lock()
	s := m.signIns[id]
	if !s.fits(p) || now.After(s.expires) {
		delete(m.signIns, id)
		m.mu.Unlock()
		return "", errors.New("the sign-in took too long, or the settings changed. Begin it again")
	}
	if s.device != "" && now.Before(s.next) {
		m.mu.Unlock()
		return "", nil
	}
	s.next = now.Add(s.interval)
	m.mu.Unlock()

	f := credentials(p)
	if s.device != "" {
		f.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
		f.Set("device_code", s.device)
	} else {
		if code = strings.TrimSpace(code); code == "" {
			return "", errors.New("enter the code that Dropbox shows at the end")
		}
		f.Set("grant_type", "authorization_code")
		f.Set("code", code)
		f.Set("code_verifier", s.verifier)
	}
	a, err := oauth(ctx, tokenAddress(p), f)
	var oe *oauthError
	if errors.As(err, &oe) {
		switch {
		case oe.code == "authorization_pending":
			return "", nil
		case oe.code == "slow_down":
			m.mu.Lock()
			s.interval += 5 * time.Second
			s.next = now.Add(s.interval)
			m.mu.Unlock()
			return "", nil
		case oe.code == "invalid_grant":
			err = errors.New("the code is not valid or no longer. Begin the sign-in again")
		}
	}
	if err != nil {
		return "", err
	}
	if a.Refresh == "" {
		return "", errors.New("the service allows only a short sign-in, which is no use for backups")
	}
	m.mu.Lock()
	delete(m.signIns, id)
	m.mu.Unlock()
	return model.SignInToken(p, a.Refresh), nil
}

// ---- Places ----

// cloud sends requests with the access of the sign-in.
type cloud struct {
	c      *http.Client
	access string
}

// forget is how long the newest token stays when nobody uses it. Microsoft ends it then.
const forget = 90 * 24 * time.Hour

func (m *Manager) openCloud(ctx context.Context, p api.BackupPlace) (place, error) {
	token := model.SignInOf(p)
	if token == "" {
		return nil, errors.New("sign in with the service first")
	}
	h := sha256.Sum256([]byte(model.Str(p.Token)))
	of := hex.EncodeToString(h[:])
	m.mu.Lock()
	if n := m.state.Tokens[of]; n.Token != "" {
		token = n.Token
	}
	m.mu.Unlock()
	f := credentials(p)
	f.Set("grant_type", "refresh_token")
	f.Set("refresh_token", token)
	a, err := oauth(ctx, tokenAddress(p), f)
	if err != nil {
		return nil, err
	}
	if a.Access == "" {
		return nil, errors.New("the service gave an answer that is not understood")
	}
	if a.Refresh != "" && a.Refresh != token {
		m.mu.Lock()
		if m.state.Tokens == nil {
			m.state.Tokens = map[string]newest{}
		}
		for k, n := range m.state.Tokens {
			if time.Since(n.Used) > forget {
				delete(m.state.Tokens, k)
			}
		}
		m.state.Tokens[of] = newest{a.Refresh, time.Now()}
		m.save()
		m.mu.Unlock()
	}
	c := &cloud{client(""), a.Access}
	folder := strings.Trim(model.Str(p.Folder), "/")
	switch p.Type {
	case api.BackupPlaceTypeGoogleDrive:
		g := &googleDrive{cloud: c, ids: map[string][]string{}}
		for _, name := range strings.Split(cmp.Or(folder, googleFolder), "/") {
			if name == "" {
				continue
			}
			if err := g.enter(ctx, name); err != nil {
				c.close()
				return nil, err
			}
		}
		return g, nil
	case api.BackupPlaceTypeOnedrive:
		return &oneDrive{c, folder}, nil
	}
	return &dropbox{c, folder}, nil
}

func (c *cloud) close() { c.c.CloseIdleConnections() }

func (c *cloud) call(ctx context.Context, method, address, kind string, body []byte, header map[string]string, answer any) (int, error) {
	r, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	r.Header.Set("Authorization", "Bearer "+c.access)
	if kind != "" {
		r.Header.Set("Content-Type", kind)
	}
	for k, v := range header {
		r.Header.Set(k, v)
	}
	status, b, err := do(c.c, r)
	if err != nil {
		var why struct {
			Error   json.RawMessage `json:"error"`
			Summary string          `json:"error_summary"` // of Dropbox
		}
		var more struct {
			Message string `json:"message"`
		}
		if status != 0 && json.Unmarshal(b, &why) == nil {
			_ = json.Unmarshal(why.Error, &more) // Dropbox has another form
			if text := cmp.Or(more.Message, why.Summary); text != "" {
				err = fmt.Errorf("the service answered: %s", text)
			} else if status == http.StatusUnauthorized {
				err = errors.New("the service does not accept the sign-in. Sign in again")
			}
		}
		return status, err
	}
	if answer != nil && json.Unmarshal(b, answer) != nil {
		return status, errors.New("the service gave an answer that is not understood")
	}
	return status, nil
}

// ---- Google Drive ----

// googleDrive only sees what this app made. Files have numbers, and several can
// have one name.
type googleDrive struct {
	*cloud
	folder string
	ids    map[string][]string
	// folders are the numbers of those below ours.
	folders map[string]string
}

const driveFolder = "application/vnd.google-apps.folder"

type driveFile struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"mimeType"`
	Size string `json:"size"`
	Time string `json:"modifiedTime"`
}

func (g *googleDrive) find(ctx context.Context, query string) ([]driveFile, error) {
	var out []driveFile
	next := ""
	for {
		q := url.Values{"q": {query}, "fields": {"nextPageToken,files(id,name,mimeType,size,modifiedTime)"}, "pageSize": {"1000"}, "orderBy": {"createdTime"}}
		if next != "" {
			q.Set("pageToken", next)
		}
		var page struct {
			Files []driveFile `json:"files"`
			Next  string      `json:"nextPageToken"`
		}
		if _, err := g.call(ctx, http.MethodGet, googleAPI+"/drive/v3/files?"+q.Encode(), "", nil, nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Files...)
		if next = page.Next; next == "" {
			return out, nil
		}
	}
}

// enter goes into a folder, and makes it when it is not there.
func (g *googleDrive) enter(ctx context.Context, name string) error {
	look := func(name string) ([]driveFile, error) {
		q := "trashed = false and mimeType = '" + driveFolder + "' and name = " + quoted(name)
		if g.folder != "" {
			q += " and '" + g.folder + "' in parents"
		} // Else anywhere, so somebody can move the first one.
		return g.find(ctx, q)
	}
	l, err := look(name)
	if err == nil && len(l) == 0 && g.folder == "" && name == googleFolder {
		l, err = look(oldGoogleFolder)
	}
	if err != nil {
		return fmt.Errorf("looking for the folder: %w", err)
	}
	if len(l) > 0 {
		g.folder = l[0].ID
		return nil
	}
	meta := map[string]any{"name": name, "mimeType": driveFolder}
	if g.folder != "" {
		meta["parents"] = []string{g.folder}
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	var f driveFile
	if _, err := g.call(ctx, http.MethodPost, googleAPI+"/drive/v3/files?fields=id", "application/json", b, nil, &f); err != nil {
		return fmt.Errorf("making the folder: %w", err)
	}
	g.folder = f.ID
	return nil
}

func (g *googleDrive) put(ctx context.Context, name string, data []byte) error {
	parent, ids := g.folder, g.ids[name]
	if strings.Contains(name, "/") {
		p, l, err := g.numbers(ctx, name)
		if err != nil {
			return err
		}
		if p == "" {
			return errors.New("the folder is no longer there")
		}
		parent, ids = p, nil
		for _, f := range l {
			ids = append(ids, f.ID)
		}
	}
	if len(ids) > 0 {
		_, err := g.call(ctx, http.MethodPatch, googleAPI+"/upload/drive/v3/files/"+url.PathEscape(ids[0])+"?uploadType=media&fields=id", "text/plain; charset=UTF-8", data, nil, nil)
		return err
	}
	meta, err := json.Marshal(map[string]any{"name": path.Base(name), "parents": []string{parent}})
	if err != nil {
		return err
	}
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for _, part := range []struct {
		kind string
		data []byte
	}{{"application/json; charset=UTF-8", meta}, {"text/plain; charset=UTF-8", data}} {
		to, err := w.CreatePart(textproto.MIMEHeader{"Content-Type": {part.kind}})
		if err != nil {
			return err
		}
		if _, err := to.Write(part.data); err != nil {
			return err
		}
	}
	if err := w.Close(); err != nil {
		return err
	}
	_, err = g.call(ctx, http.MethodPost, googleAPI+"/upload/drive/v3/files?uploadType=multipart&fields=id", "multipart/related; boundary="+w.Boundary(), b.Bytes(), nil, nil)
	return err
}

func (g *googleDrive) list(ctx context.Context) ([]string, error) {
	l, err := g.find(ctx, "trashed = false and '"+g.folder+"' in parents")
	if err != nil {
		return nil, err
	}
	clear(g.ids)
	var out []string
	for _, f := range l {
		if g.ids[f.Name] == nil {
			out = append(out, f.Name)
		}
		g.ids[f.Name] = append(g.ids[f.Name], f.ID)
	}
	return out, nil
}

func (g *googleDrive) remove(ctx context.Context, name string) error {
	ids := g.ids[name]
	if strings.Contains(name, "/") {
		_, l, err := g.numbers(ctx, name)
		if err != nil {
			return err
		}
		for _, f := range l {
			ids = append(ids, f.ID)
		}
	}
	for _, id := range ids {
		if _, err := g.call(ctx, http.MethodDelete, googleAPI+"/drive/v3/files/"+url.PathEscape(id), "", nil, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// ---- OneDrive ----

// oneDrive uses the folder that Microsoft makes for each app, under Apps.
type oneDrive struct {
	*cloud
	folder string
}

func (o *oneDrive) at(name string) string {
	p := under(o.folder, name)
	if p == "" {
		return graph + "/me/drive/special/approot"
	}
	return graph + "/me/drive/special/approot:/" + escape(p, true) + ":"
}

func (o *oneDrive) put(ctx context.Context, name string, data []byte) error {
	_, err := o.call(ctx, http.MethodPut, o.at(name)+"/content", "text/plain", data, nil, nil)
	return err
}

func (o *oneDrive) list(ctx context.Context) ([]string, error) {
	var out []string
	next := o.at("") + "/children?$select=name&$top=200"
	for next != "" {
		// The address of the next page must not lead our access elsewhere.
		if !strings.HasPrefix(next, graph+"/") {
			return nil, errors.New("the service gave an answer that is not understood")
		}
		var page struct {
			Files []struct {
				Name string `json:"name"`
			} `json:"value"`
			Next string `json:"@odata.nextLink"`
		}
		status, err := o.call(ctx, http.MethodGet, next, "", nil, nil, &page)
		if status == http.StatusNotFound && o.folder != "" {
			return nil, nil // the first copy makes it
		}
		if err != nil {
			return nil, err
		}
		for _, f := range page.Files {
			out = append(out, f.Name)
		}
		next = page.Next
	}
	return out, nil
}

func (o *oneDrive) remove(ctx context.Context, name string) error {
	_, err := o.call(ctx, http.MethodDelete, strings.TrimSuffix(o.at(name), ":"), "", nil, nil, nil)
	return err
}

// ---- Dropbox ----

type dropbox struct {
	*cloud
	folder string
}

// ascii is JSON that fits into a header.
func ascii(v any) (string, error) {
	j, err := json.Marshal(v)
	var b strings.Builder
	for _, r := range string(j) {
		switch {
		case r < 0x7f:
			b.WriteRune(r)
		case r > 0xffff:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+r>>10, 0xdc00+r&0x3ff)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String(), err
}

func (d *dropbox) put(ctx context.Context, name string, data []byte) error {
	arg, err := ascii(map[string]any{"path": "/" + under(d.folder, name), "mode": "overwrite", "mute": true})
	if err != nil {
		return err
	}
	_, err = d.call(ctx, http.MethodPost, dropboxContent+"/2/files/upload", "application/octet-stream", data, map[string]string{"Dropbox-API-Arg": arg}, nil)
	return err
}

func (d *dropbox) ask(ctx context.Context, what string, arg map[string]any, answer any) (int, error) {
	b, err := json.Marshal(arg)
	if err != nil {
		return 0, err
	}
	return d.call(ctx, http.MethodPost, dropboxAPI+"/2/files/"+what, "application/json", b, nil, answer)
}

func (d *dropbox) list(ctx context.Context) ([]string, error) {
	folder := ""
	if d.folder != "" {
		folder = "/" + d.folder
	}
	what, arg := "list_folder", map[string]any{"path": folder}
	var out []string
	for {
		var page struct {
			Files []struct {
				Name string `json:"name"`
			} `json:"entries"`
			Cursor string `json:"cursor"`
			More   bool   `json:"has_more"`
		}
		status, err := d.ask(ctx, what, arg, &page)
		if status == http.StatusConflict && strings.Contains(err.Error(), "path/not_found") {
			return nil, nil // the first copy makes it
		}
		if err != nil {
			return nil, err
		}
		for _, f := range page.Files {
			out = append(out, f.Name)
		}
		if !page.More {
			return out, nil
		}
		what, arg = "list_folder/continue", map[string]any{"cursor": page.Cursor}
	}
}

func (d *dropbox) remove(ctx context.Context, name string) error {
	_, err := d.ask(ctx, "delete_v2", map[string]any{"path": "/" + under(d.folder, name)}, nil)
	return err
}
