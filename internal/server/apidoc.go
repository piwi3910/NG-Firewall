package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	apispec "github.com/azrtydxb/Kuvryn-Guard/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// rules says who may use an operation, for the documentation. It reads the same
// lists as allowed, so that the two cannot differ.
func rules(op, method string) map[string]any {
	if slices.Contains(open, op) {
		return nil
	}
	out := map[string]any{}
	if slices.Contains(personal, op) {
		out["x-session-only"] = true
	}
	need, special := needs[op]
	if !special {
		need = model.Operate
		if method == "get" {
			need = model.Read
		}
	}
	if need != 0 {
		out["x-roles"] = model.RolesWith(need)
	}
	return out
}

// description is the API as JSON, in the order of the file.
var description = sync.OnceValues(func() ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(apispec.YAML, &doc); err != nil {
		return nil, err
	}
	root := doc.Content[0]
	var failed error
	eachPair(root, func(key string, paths *yaml.Node) {
		if key != "paths" {
			return
		}
		eachPair(paths, func(_ string, methods *yaml.Node) {
			eachPair(methods, func(method string, op *yaml.Node) {
				var id string
				eachPair(op, func(k string, v *yaml.Node) {
					if k == "operationId" {
						id = v.Value
					}
				})
				if id == "" {
					return
				}
				var more yaml.Node
				if err := more.Encode(rules(strings.ToUpper(id[:1])+id[1:], method)); err != nil {
					failed = err
				}
				op.Content = append(op.Content, more.Content...)
			})
		})
	})
	if failed != nil {
		return nil, failed
	}
	var b bytes.Buffer
	if err := writeJSON(&b, root); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
})

func eachPair(n *yaml.Node, f func(key string, value *yaml.Node)) {
	if n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		f(n.Content[i].Value, n.Content[i+1])
	}
}

// writeJSON keeps the order of the keys, which a map would lose. Settings are
// in the file in the order in which people should read them.
func writeJSON(b *bytes.Buffer, n *yaml.Node) error {
	switch n.Kind {
	case yaml.MappingNode:
		b.WriteByte('{')
		for i := 0; i+1 < len(n.Content); i += 2 {
			if i > 0 {
				b.WriteByte(',')
			}
			k, _ := json.Marshal(n.Content[i].Value)
			b.Write(k)
			b.WriteByte(':')
			if err := writeJSON(b, n.Content[i+1]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case yaml.SequenceNode:
		b.WriteByte('[')
		for i, x := range n.Content {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeJSON(b, x); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case yaml.ScalarNode:
		var v any = n.Value
		if n.Tag != "!!str" && n.Tag != "!!timestamp" {
			if err := n.Decode(&v); err != nil {
				return err
			}
		}
		out, err := json.Marshal(v)
		if err != nil {
			return err
		}
		b.Write(out)
	default:
		return fmt.Errorf("line %d of the API description cannot be written as JSON", n.Line)
	}
	return nil
}

type apiDescription []byte

func (d apiDescription) VisitGetApiDescriptionResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	_, err := w.Write(d)
	return err
}

// GetApiDescription gives the page with the API documentation its content, and other programs the API to generate a client.
func (s *Server) GetApiDescription(context.Context, api.GetApiDescriptionRequestObject) (api.GetApiDescriptionResponseObject, error) {
	b, err := description()
	return apiDescription(b), err
}
