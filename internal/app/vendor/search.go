package vendor

import (
	"math"
	"sort"
	"strings"
)

// Field weights for BM25F-style scoring.
const (
	wTemplate    = 2.0
	wDescription = 1.0
	wTags        = 3.0
	wKeywords    = 2.0
	synWeight    = 0.6 // weight of synonym-expanded query terms
	bm25K1       = 1.2
	bm25B        = 0.75
	phraseBoost  = 1.5 // multiplier when the whole query phrase equals a tag/keyword
	allTermBoost = 1.25
	maxLimit     = 100
	maxQueryLen  = 512
)

// stopwords are dropped from queries and documents.
var stopwords = map[string]bool{
	"a": true, "an": true, "the": true, "to": true, "of": true, "for": true, "on": true, "in": true,
	"and": true, "or": true, "is": true, "how": true, "do": true, "i": true, "my": true, "with": true,
	"what": true, "me": true, "from": true, "by": true, "at": true, "all": true,
}

// tokenize lowercases, splits on non-alphanumerics, drops stopwords and
// {param} placeholders, and stems.
func tokenize(s string, dst []string) []string {
	s = strings.ToLower(s)
	start := -1
	inParam := false
	for i := 0; i <= len(s); i++ {
		var c byte
		if i < len(s) {
			c = s[i]
		}
		if c == '{' {
			inParam = true
		}
		alnum := i < len(s) && (c >= 'a' && c <= 'z' || c >= '0' && c <= '9')
		if alnum && !inParam {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if w := s[start:i]; !stopwords[w] {
				dst = append(dst, stem(w))
			}
			start = -1
		}
		if c == '}' {
			inParam = false
		}
	}
	return dst
}

// stem is a deliberately light suffix stripper (plural / -ing / -ed / -ies).
func stem(w string) string {
	switch {
	case len(w) > 4 && strings.HasSuffix(w, "ies"):
		return w[:len(w)-3] + "y"
	case len(w) > 5 && strings.HasSuffix(w, "sses"):
		return w[:len(w)-2]
	case len(w) > 5 && strings.HasSuffix(w, "ing"):
		return w[:len(w)-3]
	case len(w) > 4 && strings.HasSuffix(w, "ed") && !strings.HasSuffix(w, "eed"):
		return w[:len(w)-2]
	case len(w) > 3 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && !strings.HasSuffix(w, "us") && !strings.HasSuffix(w, "is"):
		return w[:len(w)-1]
	}
	return w
}

func phraseKey(s string) string { return strings.Join(tokenize(s, nil), " ") }

// searchDoc is one indexed command.
type searchDoc struct {
	vendor  string
	cmd     *Command
	tf      map[string]float64 // weighted term frequency
	length  float64
	phrases map[string]bool // normalized tags/keywords
}

type searchIndex struct {
	docs     []searchDoc
	df       map[string]int
	avgLen   float64
	synonyms map[string]map[string][]string // vendor ("" = common) -> phrase key -> expansion keys
}

func buildSearchIndex(profiles []*Profile, common map[string][]string) *searchIndex {
	ix := &searchIndex{df: map[string]int{}, synonyms: map[string]map[string][]string{}}
	addSyn := func(vendor string, syn map[string][]string) {
		m := ix.synonyms[vendor]
		if m == nil {
			m = map[string][]string{}
			ix.synonyms[vendor] = m
		}
		for k, vs := range syn {
			kk := phraseKey(k)
			for _, v := range vs {
				vk := phraseKey(v)
				if kk == "" || vk == "" {
					continue
				}
				m[kk] = append(m[kk], vk)
				m[vk] = append(m[vk], kk) // synonyms are symmetric
			}
		}
	}
	addSyn("", common)
	var total float64
	var buf []string
	for _, p := range profiles {
		addSyn(p.ID, p.CLI.Synonyms)
		for i := range p.CLI.Commands {
			c := &p.CLI.Commands[i]
			d := searchDoc{vendor: p.ID, cmd: c, tf: map[string]float64{}, phrases: map[string]bool{}}
			addField := func(text string, w float64) {
				buf = tokenize(text, buf[:0])
				for _, t := range buf {
					d.tf[t] += w
					d.length += w
				}
			}
			addField(c.Template, wTemplate)
			addField(c.Description, wDescription)
			for _, t := range c.Tags {
				addField(t, wTags)
				d.phrases[phraseKey(t)] = true
			}
			for _, k := range c.Keywords {
				addField(k, wKeywords)
				d.phrases[phraseKey(k)] = true
			}
			for t := range d.tf {
				ix.df[t]++
			}
			total += d.length
			ix.docs = append(ix.docs, d)
		}
	}
	if len(ix.docs) > 0 {
		ix.avgLen = total / float64(len(ix.docs))
	}
	return ix
}

// SearchResult is one CLI search hit.
type SearchResult struct {
	Vendor  string  `json:"vendor"`
	Command Command `json:"command"`
	Score   float64 `json:"score"`
}

// expand returns query terms with weights, including synonym expansions.
func (ix *searchIndex) expand(query, vendor string) (map[string]float64, string, int) {
	toks := tokenize(query, nil)
	terms := make(map[string]float64, len(toks)*2)
	for _, t := range toks {
		terms[t] = 1
	}
	key := strings.Join(toks, " ")
	sets := []map[string][]string{ix.synonyms[""]}
	if vendor != "" {
		sets = append(sets, ix.synonyms[vendor])
	} else {
		for v, s := range ix.synonyms {
			if v != "" {
				sets = append(sets, s)
			}
		}
	}
	// Match every contiguous sub-phrase of the query against synonym keys.
	for i := range toks {
		for j := i + 1; j <= len(toks); j++ {
			sub := strings.Join(toks[i:j], " ")
			for _, s := range sets {
				for _, exp := range s[sub] {
					for _, t := range strings.Fields(exp) {
						if terms[t] < synWeight {
							terms[t] = synWeight
						}
					}
				}
			}
		}
	}
	return terms, key, len(toks)
}

// SearchCLI finds library commands for a task description, optionally
// restricted to a vendor and platform ("" = any). limit <= 0 means 10.
func (r *Registry) SearchCLI(query, vendor, platform string, limit int) []SearchResult {
	if limit <= 0 {
		limit = 10
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	if len(query) > maxQueryLen {
		query = query[:maxQueryLen]
	}
	ix := r.search
	terms, key, nq := ix.expand(query, vendor)
	if len(terms) == 0 {
		return nil
	}
	type qterm struct {
		t string
		w float64
	}
	qterms := make([]qterm, 0, len(terms))
	for t, w := range terms {
		qterms = append(qterms, qterm{t, w})
	}
	sort.Slice(qterms, func(a, b int) bool { return qterms[a].t < qterms[b].t })
	n := float64(len(ix.docs))
	type hit struct {
		i     int
		score float64
	}
	var hits []hit
	for i := range ix.docs {
		d := &ix.docs[i]
		if vendor != "" && d.vendor != vendor {
			continue
		}
		if !d.cmd.AppliesTo(platform) {
			continue
		}
		score := 0.0
		matchedOrig := 0
		for _, q := range qterms {
			t, qw := q.t, q.w
			tf := d.tf[t]
			if tf == 0 {
				continue
			}
			if qw == 1 {
				matchedOrig++
			}
			df := float64(ix.df[t])
			idf := math.Log(1 + (n-df+0.5)/(df+0.5))
			norm := tf * (bm25K1 + 1) / (tf + bm25K1*(1-bm25B+bm25B*d.length/ix.avgLen))
			score += qw * idf * norm
		}
		if score == 0 {
			continue
		}
		if nq > 1 && matchedOrig == nq {
			score *= allTermBoost
		}
		if d.phrases[key] {
			score *= phraseBoost
		}
		hits = append(hits, hit{i, score})
	}
	sort.SliceStable(hits, func(a, b int) bool {
		if hits[a].score != hits[b].score {
			return hits[a].score > hits[b].score
		}
		return len(ix.docs[hits[a].i].cmd.Template) < len(ix.docs[hits[b].i].cmd.Template)
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]SearchResult, len(hits))
	for k, h := range hits {
		d := &ix.docs[h.i]
		out[k] = SearchResult{Vendor: d.vendor, Command: *d.cmd, Score: math.Round(h.score*1000) / 1000}
	}
	return out
}
