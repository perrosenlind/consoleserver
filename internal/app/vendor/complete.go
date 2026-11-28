package vendor

import (
	"sort"
	"strings"
)

const maxSuggestions = 25

// trieNode is one token position of the command trie.
type trieNode struct {
	key     string // lowercased literal token
	word    string // literal token as written
	param   string // placeholder text (e.g. "{interface}") for a param node
	kids    []*trieNode
	pkid    *trieNode
	cmd     *Command // command ending here
	example *Command // first command passing through
}

func (n *trieNode) child(tok string, param bool) *trieNode {
	if param {
		if n.pkid == nil {
			n.pkid = &trieNode{param: tok}
		}
		return n.pkid
	}
	key := strings.ToLower(tok)
	i := sort.Search(len(n.kids), func(i int) bool { return n.kids[i].key >= key })
	if i < len(n.kids) && n.kids[i].key == key {
		return n.kids[i]
	}
	c := &trieNode{key: key, word: tok}
	n.kids = append(n.kids, nil)
	copy(n.kids[i+1:], n.kids[i:])
	n.kids[i] = c
	return c
}

func (n *trieNode) insert(c *Command) {
	cur := n
	for _, tok := range strings.Fields(c.Template) {
		cur = cur.child(tok, strings.ContainsRune(tok, '{'))
		if cur.example == nil {
			cur.example = c
		}
	}
	if cur != n && cur.cmd == nil {
		cur.cmd = c
	}
}

// vendorTries holds the tries of one vendor: all platforms and per platform.
type vendorTries struct {
	all  *trieNode
	plat map[string]*trieNode
}

func buildTries(profiles []*Profile) map[string]*vendorTries {
	out := make(map[string]*vendorTries, len(profiles))
	for _, p := range profiles {
		vt := &vendorTries{all: &trieNode{}, plat: map[string]*trieNode{}}
		for _, pl := range p.Platforms {
			vt.plat[pl.ID] = &trieNode{}
		}
		for i := range p.CLI.Commands {
			c := &p.CLI.Commands[i]
			vt.all.insert(c)
			for id, root := range vt.plat {
				if c.AppliesTo(id) {
					root.insert(c)
				}
			}
		}
		out[p.ID] = vt
	}
	return out
}

// Suggestion is one autocomplete candidate for the token being typed.
type Suggestion struct {
	// Text replaces line[Start:] (the partial token).
	Text  string `json:"text"`
	Start int    `json:"start"`
	Param bool   `json:"param,omitempty"` // Text is a {placeholder}
	// Complete reports that Text ends a full library command.
	Complete    bool   `json:"complete,omitempty"`
	Template    string `json:"template,omitempty"`
	Description string `json:"description,omitempty"`
}

// Complete returns suggestions for the last (partial) token of line, using
// the library of vendor/platform (platform "" = all platforms of the vendor).
// Earlier tokens may be unique abbreviations ("sh ip int"). Allocates only
// the returned slice.
func (r *Registry) Complete(vendor, platform, line string) []Suggestion {
	vt := r.tries[vendor]
	if vt == nil {
		return nil
	}
	node := vt.all
	if platform != "" {
		if pn, ok := vt.plat[platform]; ok {
			node = pn
		}
	}
	pos := 0
	for {
		start, end, ok := nextToken(line, pos)
		if !ok {
			// Line is empty or ends with whitespace: suggest the next token.
			return node.suggest("", len(line), nil)
		}
		if end == len(line) {
			return node.suggest(line[start:end], start, nil)
		}
		node = node.step(line[start:end])
		if node == nil {
			return nil
		}
		pos = end
	}
}

// nextToken finds the next whitespace-delimited token at or after pos;
// double-quoted tokens may contain spaces.
func nextToken(s string, pos int) (start, end int, ok bool) {
	i := pos
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i >= len(s) {
		return 0, 0, false
	}
	start = i
	if s[i] == '"' {
		i++
		for i < len(s) && s[i] != '"' {
			i++
		}
		if i < len(s) {
			i++
		}
	}
	for i < len(s) && s[i] != ' ' && s[i] != '\t' {
		i++
	}
	return start, i, true
}

// step consumes a complete token: exact literal, unique literal prefix, else parameter.
func (n *trieNode) step(tok string) *trieNode {
	lo := n.lowerBound(tok)
	if lo < len(n.kids) && equalFold(n.kids[lo].key, tok) {
		return n.kids[lo]
	}
	if lo < len(n.kids) && hasPrefixFold(n.kids[lo].key, tok) &&
		(lo+1 == len(n.kids) || !hasPrefixFold(n.kids[lo+1].key, tok)) {
		return n.kids[lo]
	}
	return n.pkid
}

func (n *trieNode) lowerBound(tok string) int {
	return sort.Search(len(n.kids), func(i int) bool { return cmpFold(n.kids[i].key, tok) >= 0 })
}

func (n *trieNode) suggest(partial string, start int, out []Suggestion) []Suggestion {
	lo := n.lowerBound(partial)
	cnt := 0
	for i := lo; i < len(n.kids) && hasPrefixFold(n.kids[i].key, partial); i++ {
		cnt++
	}
	addParam := n.pkid != nil && (partial == "" || cnt == 0)
	total := min(cnt, maxSuggestions)
	if addParam && total < maxSuggestions {
		total++
	}
	if total == 0 {
		return nil
	}
	out = make([]Suggestion, 0, total)
	for i := lo; i < len(n.kids) && len(out) < maxSuggestions && hasPrefixFold(n.kids[i].key, partial); i++ {
		out = append(out, n.kids[i].suggestion(n.kids[i].word, start, false))
	}
	if addParam && len(out) < maxSuggestions {
		out = append(out, n.pkid.suggestion(n.pkid.param, start, true))
	}
	return out
}

func (n *trieNode) suggestion(text string, start int, param bool) Suggestion {
	s := Suggestion{Text: text, Start: start, Param: param, Complete: n.cmd != nil}
	ex := n.cmd
	if ex == nil {
		ex = n.example
	}
	if ex != nil {
		s.Template, s.Description = ex.Template, ex.Description
	}
	return s
}

func lowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// cmpFold compares lowercase key with s folded to lowercase.
func cmpFold(key, s string) int {
	for i := 0; i < len(key) && i < len(s); i++ {
		a, b := key[i], lowerByte(s[i])
		if a != b {
			if a < b {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(key) < len(s):
		return -1
	case len(key) > len(s):
		return 1
	}
	return 0
}

func equalFold(key, s string) bool { return len(key) == len(s) && cmpFold(key, s) == 0 }

func hasPrefixFold(key, prefix string) bool {
	return len(key) >= len(prefix) && cmpFold(key[:len(prefix)], prefix) == 0
}
