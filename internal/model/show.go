package model

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

func joinWords(w []string) string { return strings.Join(w, ", ") }

// show writes a plain value or a list of them for people. Unset, false and
// empty all read as nothing.
func show(n *schema.Node, v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		if n.Secret && x != "" {
			return SecretMask
		}
		return x
	case bool:
		if !x && !n.False {
			return ""
		}
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case []any:
		var words []string
		for _, e := range x {
			words = append(words, fmt.Sprint(e))
		}
		return joinWords(words)
	}
	return fmt.Sprint(v)
}
