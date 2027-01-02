// Package page has the look of the pages that kvguardd shows to people who are not
// signed in to the web interface.
package page

import (
	_ "embed"
	"html/template"
)

//go:embed style.css
var style string

// New starts a template that can put the style in its head with {{style}}.
func New(name string) *template.Template {
	return template.New(name).Funcs(template.FuncMap{"style": func() template.CSS { return template.CSS(style) }})
}
