// Package apispec holds the OpenAPI file that defines Kuvryn Guard's API,
// configuration model and command line.
package apispec

import _ "embed"

//go:embed openapi.yaml
var YAML []byte
