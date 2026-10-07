// Package registry loads and checks class definitions. A class is the unit of
// policy: schema, owner, retention class, sampling and the fail-closed flag.
package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Problem is one finding against a class file or an event.
type Problem struct {
	Path    string
	Message string
}

func (p Problem) String() string { return p.Path + ": " + p.Message }

// Field types an extension may declare.
const (
	TypeString     = "string"
	TypeInteger    = "integer"
	TypeNumber     = "number"
	TypeBoolean    = "boolean"
	TypeTimestamp  = "timestamp"
	TypeEnum       = "enum"
	TypePayloadRef = "payload_ref"
	TypeStringList = "string_list"
	TypeObject     = "object"
)

var FieldTypes = []string{
	TypeString, TypeInteger, TypeNumber, TypeBoolean, TypeTimestamp,
	TypeEnum, TypePayloadRef, TypeStringList, TypeObject,
}

var RetentionClasses = []string{"control", "execution", "payload", "derived"}

// Field is one typed extension field.
type Field struct {
	Name        string
	Type        string
	Required    bool
	Values      []string
	Description string
}

// Sampling is the class's published sampling rule. None means kept whole.
type Sampling struct {
	None        bool
	Rate        float64
	Rule        string
	RuleVersion int
}

// Class is one registered class at one version.
type Class struct {
	Name           string
	Version        int
	Owner          string
	RetentionClass string
	FailClosed     bool
	Sampling       Sampling
	OCSF           string // empty when the class is in the service's own namespace
	Description    string
	Fields         []Field // in file order
	Sensitive      []string
	File           string
}

// Field returns the named extension field.
func (c *Class) Field(name string) (Field, bool) {
	for _, f := range c.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return Field{}, false
}

// Registry is a set of classes keyed by name and version.
type Registry struct {
	byKey  map[string]*Class
	latest map[string]int
	digest string
}

func key(name string, version int) string { return name + "@" + strconv.Itoa(version) }

// Lookup returns a class at an exact version.
func (r *Registry) Lookup(name string, version int) (*Class, bool) {
	c, ok := r.byKey[key(name, version)]
	return c, ok
}

// Has reports whether any version of the class is registered.
func (r *Registry) Has(name string) bool { _, ok := r.latest[name]; return ok }

// Latest returns the newest version of a class.
func (r *Registry) Latest(name string) (*Class, bool) {
	v, ok := r.latest[name]
	if !ok {
		return nil, false
	}
	return r.Lookup(name, v)
}

// All returns every class version, sorted by name then version.
func (r *Registry) All() []*Class {
	out := make([]*Class, 0, len(r.byKey))
	for _, c := range r.byKey {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// LatestAll returns the newest version of every class, sorted by name.
func (r *Registry) LatestAll() []*Class {
	var out []*Class
	for _, c := range r.All() {
		if r.latest[c.Name] == c.Version {
			out = append(out, c)
		}
	}
	return out
}

// Digest identifies the registry content, so generated code can be tied to it.
func (r *Registry) Digest() string { return r.digest }

var (
	classNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	fieldNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	ocsfRe      = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	versionedRe = regexp.MustCompile(`^(.+)\.v([1-9][0-9]*)$`)
)

// Names an extension field may not take: they are constructor arguments for
// the core, or keywords in a generated language.
var reservedFieldNames = map[string]bool{
	"principal": true, "action": true, "outcome": true, "resource": true,
	"authority": true, "payload": true, "extension": true, "id": true,
	"class": true, "type": true, "from": true, "import": true, "return": true,
	"def": true, "func": true, "for": true, "if": true, "in": true, "is": true,
	"not": true, "or": true, "and": true, "as": true, "with": true, "new": true,
	"default": true, "package": true, "var": true, "let": true, "const": true,
	"function": true, "range": true, "map": true, "go": true, "pass": true,
	"none": true, "true": true, "false": true, "null": true, "self": true,
	"this": true, "global": true, "lambda": true, "try": true, "while": true,
}

var topKeys = map[string]bool{
	"class": true, "version": true, "owner": true, "retention_class": true,
	"fail_closed": true, "sampling": true, "ocsf": true, "extension": true,
	"sensitive": true,
}

// ParseClassFile reads and checks one class file on its own. Rules that span
// files (file naming, version runs, name collisions) are applied by Load.
func ParseClassFile(path string) (*Class, []Problem) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, []Problem{{path, err.Error()}}
	}
	return parseClass(path, data)
}

func parseClass(path string, data []byte) (*Class, []Problem) {
	var probs []Problem
	add := func(format string, a ...any) { probs = append(probs, Problem{path, fmt.Sprintf(format, a...)}) }

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, []Problem{{path, "not valid YAML: " + err.Error()}}
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, []Problem{{path, "a class file must be one YAML mapping"}}
	}
	keys, order, dup := mapping(doc.Content[0])
	for _, d := range dup {
		add("key %q appears more than once", d)
	}
	for _, k := range order {
		if !topKeys[k] && k != "description" {
			add("unknown key %q", k)
		}
	}
	for _, k := range []string{"class", "version", "owner", "retention_class", "fail_closed", "sampling", "ocsf", "extension", "sensitive"} {
		if _, ok := keys[k]; !ok {
			add("missing required key %q", k)
		}
	}

	c := &Class{File: path}
	if n, ok := keys["class"]; ok {
		if s, ok := scalar(n, "!!str"); !ok || !classNameRe.MatchString(s) {
			add("class must be a dotted lowercase name such as agent.tool.call")
		} else {
			c.Name = s
		}
	}
	if n, ok := keys["version"]; ok {
		s, ok := scalar(n, "!!int")
		v, err := strconv.Atoi(s)
		if !ok || err != nil || v < 1 {
			add("version must be an integer of 1 or more")
		} else {
			c.Version = v
		}
	}
	if n, ok := keys["owner"]; ok {
		if s, ok := scalar(n, "!!str"); !ok || strings.TrimSpace(s) == "" {
			add("owner must name a team")
		} else {
			c.Owner = s
		}
	}
	if n, ok := keys["description"]; ok {
		if s, ok := scalar(n, "!!str"); ok {
			c.Description = s
		} else {
			add("description must be a string")
		}
	}
	if n, ok := keys["retention_class"]; ok {
		if s, ok := scalar(n, "!!str"); !ok || !contains(RetentionClasses, s) {
			add("retention_class must be one of %s", strings.Join(RetentionClasses, ", "))
		} else {
			c.RetentionClass = s
		}
	}
	if n, ok := keys["fail_closed"]; ok {
		if s, ok := scalar(n, "!!bool"); !ok {
			add("fail_closed must be true or false")
		} else {
			c.FailClosed = s == "true"
		}
	}
	if n, ok := keys["sampling"]; ok {
		s, err := parseSampling(n)
		if err != nil {
			add("sampling: %v", err)
		} else {
			c.Sampling = s
			if c.RetentionClass == "control" && !s.None {
				add("a control class is never sampled: sampling must be none")
			}
		}
	}
	if n, ok := keys["ocsf"]; ok {
		if n.Tag != "!!null" {
			if s, ok := scalar(n, "!!str"); !ok || !ocsfRe.MatchString(s) {
				add("ocsf must be null or an OCSF class name in snake_case")
			} else {
				c.OCSF = s
			}
		}
	}
	if n, ok := keys["extension"]; ok {
		if n.Kind != yaml.MappingNode {
			add("extension must be a mapping of field name to definition (use {} for none)")
		} else {
			fields, _, fdup := mapping(n)
			for _, d := range fdup {
				add("extension field %q appears more than once", d)
			}
			for i := 0; i+1 < len(n.Content); i += 2 {
				name := n.Content[i].Value
				f, errs := parseField(name, fields[name])
				for _, e := range errs {
					add("extension.%s: %s", name, e)
				}
				c.Fields = append(c.Fields, f)
			}
		}
	}
	if n, ok := keys["sensitive"]; ok {
		if n.Kind != yaml.SequenceNode {
			add("sensitive must be a list of extension field names (use [] for none)")
		} else {
			seen := map[string]bool{}
			for _, e := range n.Content {
				s, ok := scalar(e, "!!str")
				if !ok {
					add("sensitive entries must be field names")
					continue
				}
				if seen[s] {
					add("sensitive lists %q more than once", s)
				}
				seen[s] = true
				if _, ok := c.Field(s); !ok {
					add("sensitive names %q, which is not an extension field", s)
				}
				c.Sensitive = append(c.Sensitive, s)
			}
		}
	}
	return c, probs
}

func parseField(name string, n *yaml.Node) (Field, []string) {
	f := Field{Name: name}
	var errs []string
	if !fieldNameRe.MatchString(name) {
		errs = append(errs, "field names are lowercase with underscores")
	}
	if reservedFieldNames[name] {
		errs = append(errs, "this name is reserved")
	}
	if n.Kind != yaml.MappingNode {
		return f, append(errs, "definition must be a mapping with a type")
	}
	keys, order, dup := mapping(n)
	for _, d := range dup {
		errs = append(errs, fmt.Sprintf("key %q appears more than once", d))
	}
	for _, k := range order {
		switch k {
		case "type", "required", "values", "description":
		default:
			errs = append(errs, fmt.Sprintf("unknown key %q", k))
		}
	}
	if t, ok := keys["type"]; !ok {
		errs = append(errs, "missing type")
	} else if s, ok := scalar(t, "!!str"); !ok || !contains(FieldTypes, s) {
		errs = append(errs, "type must be one of "+strings.Join(FieldTypes, ", "))
	} else {
		f.Type = s
	}
	if r, ok := keys["required"]; ok {
		if s, ok := scalar(r, "!!bool"); !ok {
			errs = append(errs, "required must be true or false")
		} else {
			f.Required = s == "true"
		}
	}
	if d, ok := keys["description"]; ok {
		if s, ok := scalar(d, "!!str"); ok {
			f.Description = s
		} else {
			errs = append(errs, "description must be a string")
		}
	}
	v, hasValues := keys["values"]
	switch {
	case f.Type == TypeEnum && !hasValues:
		errs = append(errs, "an enum needs values")
	case f.Type != TypeEnum && f.Type != "" && hasValues:
		errs = append(errs, "values is only for an enum")
	case hasValues:
		if v.Kind != yaml.SequenceNode || len(v.Content) == 0 {
			errs = append(errs, "values must be a non-empty list")
			break
		}
		seen := map[string]bool{}
		for _, e := range v.Content {
			s, ok := scalar(e, "!!str")
			if !ok || s == "" {
				errs = append(errs, "enum values must be non-empty strings")
				continue
			}
			if seen[s] {
				errs = append(errs, fmt.Sprintf("enum value %q appears more than once", s))
			}
			seen[s] = true
			f.Values = append(f.Values, s)
		}
	}
	return f, errs
}

func parseSampling(n *yaml.Node) (Sampling, error) {
	if s, ok := scalar(n, "!!str"); ok {
		if s == "none" {
			return Sampling{None: true}, nil
		}
		return Sampling{}, errors.New(`must be "none" or a mapping with rate, rule and rule_version`)
	}
	if n.Kind != yaml.MappingNode {
		return Sampling{}, errors.New(`must be "none" or a mapping with rate, rule and rule_version`)
	}
	keys, order, _ := mapping(n)
	for _, k := range order {
		if k != "rate" && k != "rule" && k != "rule_version" {
			return Sampling{}, fmt.Errorf("unknown key %q", k)
		}
	}
	var s Sampling
	rn, ok := keys["rate"]
	if !ok || rn.Kind != yaml.ScalarNode {
		return s, errors.New("missing rate")
	}
	rate, err := strconv.ParseFloat(rn.Value, 64)
	if err != nil || rate <= 0 || rate > 1 {
		return s, errors.New("rate must be above 0 and at most 1")
	}
	s.Rate = rate
	if rule, ok := keys["rule"]; !ok {
		return s, errors.New("missing rule")
	} else if v, ok := scalar(rule, "!!str"); !ok || v == "" {
		return s, errors.New("rule must name the published sampling rule")
	} else {
		s.Rule = v
	}
	rv, ok := keys["rule_version"]
	if !ok {
		return s, errors.New("missing rule_version")
	}
	v, ok := scalar(rv, "!!int")
	n2, err := strconv.Atoi(v)
	if !ok || err != nil || n2 < 1 {
		return s, errors.New("rule_version must be an integer of 1 or more")
	}
	s.RuleVersion = n2
	return s, nil
}

func mapping(n *yaml.Node) (keys map[string]*yaml.Node, order, dup []string) {
	keys = map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i].Value
		if _, ok := keys[k]; ok {
			dup = append(dup, k)
			continue
		}
		keys[k] = n.Content[i+1]
		order = append(order, k)
	}
	return
}

func scalar(n *yaml.Node, tag string) (string, bool) {
	if n.Kind != yaml.ScalarNode || n.Tag != tag {
		return "", false
	}
	return n.Value, true
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Load reads every class file under dir and applies all rules. The registry
// is returned only when there are no problems.
func Load(dir string) (*Registry, []Problem) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, []Problem{{dir, err.Error()}}
	}
	if !info.IsDir() {
		return nil, []Problem{{dir, "not a directory"}}
	}
	return LoadFS(os.DirFS(dir), dir)
}

// LoadFS is Load over any file system, such as the registry embedded in a
// binary. name labels problems.
func LoadFS(fsys fs.FS, name string) (*Registry, []Problem) {
	var files []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, []Problem{{name, err.Error()}}
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, []Problem{{name, "no class files found"}}
	}

	r := &Registry{byKey: map[string]*Class{}, latest: map[string]int{}}
	var probs []Problem
	h := sha256.New()
	versions := map[string][]int{}
	for _, rel := range files {
		f := path.Join(filepath.ToSlash(name), rel)
		data, err := fs.ReadFile(fsys, rel)
		if err != nil {
			probs = append(probs, Problem{f, err.Error()})
			continue
		}
		fmt.Fprintf(h, "%s\x00%d\x00", rel, len(data))
		h.Write(data)

		c, ps := parseClass(f, data)
		probs = append(probs, ps...)
		if c == nil || c.Name == "" || c.Version == 0 {
			continue
		}
		if msg := checkFileName(rel, c); msg != "" {
			probs = append(probs, Problem{f, msg})
		}
		k := key(c.Name, c.Version)
		if prev, ok := r.byKey[k]; ok {
			probs = append(probs, Problem{f, fmt.Sprintf("class %s version %d is already defined in %s", c.Name, c.Version, prev.File)})
			continue
		}
		r.byKey[k] = c
		versions[c.Name] = append(versions[c.Name], c.Version)
		if c.Version > r.latest[c.Name] {
			r.latest[c.Name] = c.Version
		}
	}
	generated := map[string]string{}
	for name, vs := range versions {
		sort.Ints(vs)
		for i, v := range vs {
			if v != i+1 {
				c := r.byKey[key(name, v)]
				probs = append(probs, Problem{c.File, fmt.Sprintf("class %s has version %d but no version %d", name, v, i+1)})
				break
			}
		}
		flat := strings.ReplaceAll(name, ".", "_")
		if other, ok := generated[flat]; ok {
			probs = append(probs, Problem{r.byKey[key(name, vs[0])].File, fmt.Sprintf("class %s and class %s would generate the same constructor name", name, other)})
		}
		generated[flat] = name
	}
	sort.SliceStable(probs, func(i, j int) bool { return probs[i].Path < probs[j].Path })
	if len(probs) > 0 {
		return nil, probs
	}
	r.digest = "sha256:" + hex.EncodeToString(h.Sum(nil))
	return r, nil
}

// checkFileName ties a class to its file: registry/<pack>/<stem>[.vN].yaml,
// where <stem> is the class name, with the pack prefix optional.
func checkFileName(rel string, c *Class) string {
	parts := strings.Split(rel, "/")
	if len(parts) != 2 {
		return "class files live one level down, in registry/<pack>/"
	}
	pack := parts[0]
	stem := strings.TrimSuffix(strings.TrimSuffix(parts[1], ".yaml"), ".yml")
	fileVersion := 1
	if m := versionedRe.FindStringSubmatch(stem); m != nil {
		stem = m[1]
		fileVersion, _ = strconv.Atoi(m[2])
	}
	if stem != c.Name && pack+"."+stem != c.Name {
		return fmt.Sprintf("file name does not match class %s", c.Name)
	}
	if fileVersion != c.Version {
		return fmt.Sprintf("version %d belongs in a file ending .v%d.yaml (version 1 has no suffix)", c.Version, c.Version)
	}
	return ""
}

// CheckAgainst compares this registry with an earlier one and reports any
// change that is not additive. Removing a field needs a new class version.
func (r *Registry) CheckAgainst(base *Registry) []Problem {
	var probs []Problem
	for _, old := range base.All() {
		cur, ok := r.Lookup(old.Name, old.Version)
		if !ok {
			probs = append(probs, Problem{old.File, fmt.Sprintf("class %s version %d was removed; a registered version stays forever", old.Name, old.Version)})
			continue
		}
		add := func(format string, a ...any) {
			probs = append(probs, Problem{cur.File, fmt.Sprintf("%s v%d: ", cur.Name, cur.Version) + fmt.Sprintf(format, a...)})
		}
		if cur.RetentionClass != old.RetentionClass {
			add("retention_class changed from %s to %s; that needs a new version", old.RetentionClass, cur.RetentionClass)
		}
		if cur.FailClosed != old.FailClosed {
			add("fail_closed changed; that needs a new version")
		}
		for _, of := range old.Fields {
			nf, ok := cur.Field(of.Name)
			if !ok {
				add("field %s was removed; removing a field is a new class version", of.Name)
				continue
			}
			if nf.Type != of.Type {
				add("field %s changed type from %s to %s", of.Name, of.Type, nf.Type)
			}
			if nf.Required != of.Required {
				add("field %s changed whether it is required", of.Name)
			}
			for _, v := range of.Values {
				if !contains(nf.Values, v) {
					add("field %s lost enum value %q", of.Name, v)
				}
			}
		}
		for _, nf := range cur.Fields {
			if _, ok := old.Field(nf.Name); !ok && nf.Required {
				add("new field %s must be optional; existing emitters do not send it", nf.Name)
			}
		}
	}
	return probs
}
