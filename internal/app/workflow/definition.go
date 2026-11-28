package workflow

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/expr"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/docdecode"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Limits on definitions.
const (
	MaxSteps          = 256
	MaxInputs         = 64
	MaxRetries        = 10
	MaxParallelism    = 16
	DefaultParallel   = 4
	MaxOutputBytes    = 64 << 10 // serialized outputs per step
	MaxStringOutput   = 16 << 10 // any single string output (larger strings are truncated)
	maxSubflowDepth   = 4
	maxGotoTransition = 64
)

// Definition is a workflow: typed inputs and a DAG of steps.
type Definition struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Version     int            `json:"version,omitempty"`
	Inputs      []Input        `json:"inputs,omitempty"`
	Vars        map[string]any `json:"vars,omitempty"` // initial run variables
	Steps       []Step         `json:"steps"`
	// Concurrency is the per-run parallelism limit (default 4, max 16).
	Concurrency int `json:"concurrency,omitempty"`
	// Timeout bounds the whole run (0 = none).
	Timeout contracts.Duration `json:"timeout,omitempty"`
	// UI holds editor-only data (canvas positions etc.); ignored by the engine.
	UI map[string]any `json:"ui,omitempty"`
}

// InputType enumerates typed workflow inputs.
type InputType string

const (
	InputText        InputType = "text"
	InputInteger     InputType = "integer"
	InputBoolean     InputType = "boolean"
	InputIP          InputType = "ip"
	InputSubnet      InputType = "subnet"
	InputInterface   InputType = "interface"
	InputFile        InputType = "file"
	InputDevice      InputType = "device"
	InputDeviceGroup InputType = "device_group"
	InputTimeout     InputType = "timeout"
	InputSecret      InputType = "secret"
)

// InputTypes lists all input types.
var InputTypes = []InputType{InputText, InputInteger, InputBoolean, InputIP, InputSubnet, InputInterface,
	InputFile, InputDevice, InputDeviceGroup, InputTimeout, InputSecret}

// Input declares one typed input.
type Input struct {
	Name        string    `json:"name"`
	Type        InputType `json:"type"`
	Label       string    `json:"label,omitempty"`
	Description string    `json:"description,omitempty"`
	Required    bool      `json:"required,omitempty"`
	Default     any       `json:"default,omitempty"`
	Enum        []any     `json:"enum,omitempty"`
	Min         *float64  `json:"min,omitempty"` // integer: value; text: length
	Max         *float64  `json:"max,omitempty"`
	Pattern     string    `json:"pattern,omitempty"` // text: regex the value must match
}

// Failure actions.
const (
	OnFailureFail     = "fail"
	OnFailureContinue = "continue"
	OnFailureGoto     = "goto"
)

// Step is one node of the workflow DAG.
type Step struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	Type string `json:"type"`
	// Params are node-type specific; every string is an expr template.
	Params    map[string]any `json:"params,omitempty"`
	DependsOn []string       `json:"depends_on,omitempty"`
	// Condition (expression or template) must be truthy for the step to run;
	// otherwise the step is skipped.
	Condition string             `json:"condition,omitempty"`
	Timeout   contracts.Duration `json:"timeout,omitempty"`
	Retry     *Retry             `json:"retry,omitempty"`
	// OnFailure: fail (default) | continue | goto (with Goto = handler step id).
	OnFailure string `json:"on_failure,omitempty"`
	Goto      string `json:"goto,omitempty"`
	// Outputs maps output names to templates evaluated after the step
	// succeeds, with the raw node outputs available as result.*.
	Outputs map[string]string `json:"outputs,omitempty"`
	// Idempotent overrides the node type's default (used on resume).
	Idempotent *bool          `json:"idempotent,omitempty"`
	UI         map[string]any `json:"ui,omitempty"`
}

// Retry policy. Attempt n (n>=2) waits Backoff * Factor^(n-2), capped at MaxBackoff.
type Retry struct {
	Max        int                `json:"max"`
	Backoff    contracts.Duration `json:"backoff,omitempty"`
	Factor     float64            `json:"factor,omitempty"` // default 1 (constant)
	MaxBackoff contracts.Duration `json:"max_backoff,omitempty"`
}

func (r *Retry) delay(attempt int) time.Duration {
	if r == nil {
		return 0
	}
	d := float64(r.Backoff)
	f := r.Factor
	if f <= 0 {
		f = 1
	}
	for i := 2; i < attempt; i++ {
		d *= f
		if r.MaxBackoff > 0 && d > float64(r.MaxBackoff) {
			break
		}
	}
	if r.MaxBackoff > 0 && d > float64(r.MaxBackoff) {
		d = float64(r.MaxBackoff)
	}
	return time.Duration(d)
}

// Parse decodes a JSON or YAML definition and validates it.
func Parse(data []byte) (*Definition, error) {
	var d Definition
	if err := docdecode.Decode(data, &d); err != nil {
		return nil, err
	}
	d.normalize()
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return &d, nil
}

func (d *Definition) normalize() {
	for i := range d.Steps {
		for k, v := range d.Steps[i].UI {
			d.Steps[i].UI[k] = docdecode.Normalize(v)
		}
		if d.Steps[i].Params != nil {
			docdecode.Normalize(d.Steps[i].Params)
		}
	}
	for i := range d.Inputs {
		d.Inputs[i].Default = docdecode.Normalize(d.Inputs[i].Default)
		for j := range d.Inputs[i].Enum {
			d.Inputs[i].Enum[j] = docdecode.Normalize(d.Inputs[i].Enum[j])
		}
	}
	if d.Vars != nil {
		docdecode.Normalize(d.Vars)
	}
}

// ValidationError lists all problems of a definition.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return "invalid workflow: " + strings.Join(e.Problems, "; ")
}

var (
	idPattern   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	namePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

// StepByID returns the step with id, or nil.
func (d *Definition) StepByID(id string) *Step {
	for i := range d.Steps {
		if d.Steps[i].ID == id {
			return &d.Steps[i]
		}
	}
	return nil
}

// Validate checks structure, references, types and the DAG.
func (d *Definition) Validate() error {
	var probs []string
	add := func(f string, a ...any) { probs = append(probs, fmt.Sprintf(f, a...)) }
	if d.ID != "" && !idPattern.MatchString(d.ID) {
		add("bad workflow id %q", d.ID)
	}
	if len(d.Steps) == 0 {
		add("no steps")
	}
	if len(d.Steps) > MaxSteps {
		add("more than %d steps", MaxSteps)
	}
	if len(d.Inputs) > MaxInputs {
		add("more than %d inputs", MaxInputs)
	}
	if d.Concurrency < 0 || d.Concurrency > MaxParallelism {
		add("concurrency must be 0..%d", MaxParallelism)
	}
	if d.Timeout < 0 {
		add("negative timeout")
	}
	inputs := map[string]bool{}
	for _, in := range d.Inputs {
		if !namePattern.MatchString(in.Name) {
			add("input %q: bad name", in.Name)
		}
		if inputs[in.Name] {
			add("input %q: duplicate", in.Name)
		}
		inputs[in.Name] = true
		if !validInputType(in.Type) {
			add("input %q: unknown type %q", in.Name, in.Type)
			continue
		}
		if in.Pattern != "" {
			if _, err := regexp.Compile(in.Pattern); err != nil {
				add("input %q: bad pattern: %v", in.Name, err)
			}
		}
		if in.Default != nil {
			if in.Type == InputSecret {
				add("input %q: secrets cannot have defaults", in.Name)
			} else if _, err := coerceInput(in, in.Default); err != nil {
				add("input %q: default: %v", in.Name, err)
			}
		}
	}
	for k := range d.Vars {
		if !namePattern.MatchString(k) {
			add("var %q: bad name", k)
		}
	}
	ids := map[string]int{}
	for i, s := range d.Steps {
		if !idPattern.MatchString(s.ID) {
			add("step %d: bad id %q", i, s.ID)
		}
		if _, dup := ids[s.ID]; dup {
			add("step %q: duplicate id", s.ID)
		}
		ids[s.ID] = i
	}
	handlers := map[string]bool{}
	for _, s := range d.Steps {
		if s.OnFailure == OnFailureGoto {
			handlers[s.Goto] = true
		}
	}
	for _, s := range d.Steps {
		p := func(f string, a ...any) { add("step %q: "+f, append([]any{s.ID}, a...)...) }
		spec, ok := catalogByType[s.Type]
		if !ok {
			p("unknown type %q", s.Type)
		}
		seen := map[string]bool{}
		for _, dep := range s.DependsOn {
			if _, ok := ids[dep]; !ok {
				p("depends on unknown step %q", dep)
			}
			if dep == s.ID {
				p("depends on itself")
			}
			if seen[dep] {
				p("duplicate dependency %q", dep)
			}
			seen[dep] = true
		}
		if handlers[s.ID] && len(s.DependsOn) > 0 {
			p("failure handler (goto target) must not have depends_on")
		}
		if s.Timeout < 0 {
			p("negative timeout")
		}
		if s.Retry != nil && (s.Retry.Max < 0 || s.Retry.Max > MaxRetries || s.Retry.Backoff < 0 || s.Retry.Factor < 0 || s.Retry.MaxBackoff < 0) {
			p("retry: max must be 0..%d and durations non-negative", MaxRetries)
		}
		switch s.OnFailure {
		case "", OnFailureFail, OnFailureContinue:
			if s.Goto != "" {
				p("goto set without on_failure=goto")
			}
		case OnFailureGoto:
			if _, ok := ids[s.Goto]; !ok {
				p("goto unknown step %q", s.Goto)
			} else if s.Goto == s.ID {
				p("goto itself")
			}
		default:
			p("bad on_failure %q", s.OnFailure)
		}
		refs, err := expr.TemplateRefs(paramsForRefs(&s))
		if err != nil {
			p("params: %v", err)
		}
		if s.Condition != "" {
			c := s.Condition
			if strings.Contains(c, "${") {
				t, err := expr.CompileTemplate(c)
				if err != nil {
					p("condition: %v", err)
				} else {
					refs = append(refs, t.Refs()...)
				}
			} else if e, err := expr.Compile(c); err != nil {
				p("condition: %v", err)
			} else {
				refs = append(refs, e.Refs()...)
			}
		}
		for name, o := range s.Outputs {
			if !namePattern.MatchString(name) {
				p("output %q: bad name", name)
			}
			t, err := expr.CompileTemplate(o)
			if err != nil {
				p("output %q: %v", name, err)
				continue
			}
			refs = append(refs, t.Refs()...)
		}
		for _, r := range refs {
			parts := strings.Split(r, ".")
			switch parts[0] {
			case "steps":
				if len(parts) > 1 && parts[1] != "*" {
					if _, ok := ids[parts[1]]; !ok {
						p("references unknown step %q", parts[1])
					}
				}
			case "inputs":
				if len(parts) > 1 && parts[1] != "*" && !inputs[parts[1]] {
					p("references unknown input %q", parts[1])
				}
			case "vars", "run", "result", "workflow":
			default:
				p("unknown reference root %q", parts[0])
			}
		}
		if ok && spec.validate != nil {
			for _, msg := range spec.validate(d, &s) {
				p("%s", msg)
			}
		}
	}
	if len(probs) == 0 {
		if _, err := d.topoOrder(); err != nil {
			add("%v", err)
		}
	}
	if len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

func validInputType(t InputType) bool {
	for _, x := range InputTypes {
		if x == t {
			return true
		}
	}
	return false
}

// topoOrder returns step ids in a deterministic topological order (Kahn's
// algorithm, ties broken by definition order), or an error naming a cycle.
func (d *Definition) topoOrder() ([]string, error) {
	indeg := map[string]int{}
	children := map[string][]string{}
	pos := map[string]int{}
	for i, s := range d.Steps {
		pos[s.ID] = i
		indeg[s.ID] += 0
		for _, dep := range s.DependsOn {
			indeg[s.ID]++
			children[dep] = append(children[dep], s.ID)
		}
	}
	var ready []string
	for _, s := range d.Steps {
		if indeg[s.ID] == 0 {
			ready = append(ready, s.ID)
		}
	}
	var out []string
	for len(ready) > 0 {
		sort.Slice(ready, func(i, j int) bool { return pos[ready[i]] < pos[ready[j]] })
		id := ready[0]
		ready = ready[1:]
		out = append(out, id)
		for _, c := range children[id] {
			indeg[c]--
			if indeg[c] == 0 {
				ready = append(ready, c)
			}
		}
	}
	if len(out) != len(d.Steps) {
		var cyc []string
		for _, s := range d.Steps {
			if indeg[s.ID] > 0 {
				cyc = append(cyc, s.ID)
			}
		}
		return nil, fmt.Errorf("dependency cycle among steps %v", cyc)
	}
	return out, nil
}

// TopoOrder returns step ids in deterministic topological order.
func (d *Definition) TopoOrder() ([]string, error) { return d.topoOrder() }

// paramsForRefs returns the params whose templates are rendered by the
// workflow engine (an inline macro is rendered by the macro engine).
func paramsForRefs(s *Step) map[string]any {
	if s.Type != "macro" {
		return s.Params
	}
	out := map[string]any{}
	for k, v := range s.Params {
		if k != "macro" {
			out[k] = v
		}
	}
	return out
}
