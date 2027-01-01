package schema

// TakeIDs removes the uuids of all entries in t, which n describes, and returns them
// by the place of the entry. What is left says the same to software that does not
// know them.
func TakeIDs(n *Node, t map[string]any) map[string]string {
	out := map[string]string{}
	eachEntry(n, t, "", func(at string, m map[string]any) {
		if id, _ := m[ID].(string); id != "" {
			out[at] = id
		}
		delete(m, ID)
	})
	return out
}

// GiveIDs puts back what TakeIDs took.
func GiveIDs(n *Node, t map[string]any, ids map[string]string) {
	eachEntry(n, t, "", func(at string, m map[string]any) {
		if id := ids[at]; id != "" {
			m[ID] = id
		}
	})
}

func eachEntry(n *Node, t map[string]any, at string, f func(at string, m map[string]any)) {
	for _, c := range n.Children {
		here := at + "/" + c.JSON
		switch v := t[c.JSON].(type) {
		case map[string]any:
			eachEntry(c, v, here, f)
		case []any:
			for _, e := range v {
				if m, ok := e.(map[string]any); ok && c.Kind == Collection {
					key, _ := m[c.Key].(string)
					f(here+"/"+key, m)
					eachEntry(c, m, here+"/"+key, f)
				}
			}
		}
	}
}
