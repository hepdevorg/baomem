package baomem

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	hclparser "github.com/hashicorp/hcl/hcl/parser"
	jsonparser "github.com/hashicorp/hcl/json/parser"
)

const (
	capDeny uint32 = 1 << iota
	capCreate
	capRead
	capUpdate
	capDelete
	capList
	capSudo
	capPatch
	capScan
)

var capabilityBits = map[string]uint32{
	"deny": capDeny, "create": capCreate, "read": capRead, "update": capUpdate, "delete": capDelete,
	"list": capList, "sudo": capSudo, "patch": capPatch, "scan": capScan,
}

// permissions is what one path rule grants, merged across policies as
// OpenBao merges them.
type permissions struct {
	capabilities uint32
	minWrap      time.Duration
	maxWrap      time.Duration
	allowed      map[string][]any
	denied       map[string][]any
	required     []string
}

// rule is one parsed path block. Its path is the full path from the root
// namespace, without a trailing glob when prefix is set.
type rule struct {
	path      string
	prefix    bool
	segments  bool
	templated bool
	// expiration ends the rule; zero for never.
	expiration time.Time
	perms      permissions
}

type policy struct {
	name     string
	raw      string
	rules    []rule
	modified time.Time
}

// pathBlock is a path block's HCL, decoded as OpenBao decodes it so that
// malformed values fail with the same messages.
type pathBlock struct {
	Policy            string           `hcl:"policy"`
	Capabilities      []string         `hcl:"capabilities"`
	MinWrappingTTL    any              `hcl:"min_wrapping_ttl"`
	MaxWrappingTTL    any              `hcl:"max_wrapping_ttl"`
	AllowedParameters map[string][]any `hcl:"allowed_parameters"`
	DeniedParameters  map[string][]any `hcl:"denied_parameters"`
	Required          []string         `hcl:"required_parameters"`
	Expiration        string           `hcl:"expiration"`
}

var (
	topLevelKeys = []string{"name", "path"}
	pathKeys     = []string{
		"comment", "policy", "capabilities", "allowed_parameters", "denied_parameters", "required_parameters",
		"min_wrapping_ttl", "max_wrapping_ttl", "mfa_methods", "pagination_limit", "expiration",
		"list_scan_response_keys_filter_path", "control_group",
	}
	oldPolicies = map[string][]string{
		"deny":  {"deny"},
		"read":  {"read", "list"},
		"write": {"create", "read", "update", "delete", "list"},
		"sudo":  {"create", "read", "update", "delete", "list", "sudo"},
	}
)

// parsePolicy reads an ACL policy written in namespace nsPath.
func parsePolicy(name, nsPath, rules string, now time.Time) (*policy, error) {
	file, err := parseHCL(rules)
	if err != nil {
		return nil, fmt.Errorf("failed to parse policy: %w", err)
	}

	list, ok := file.Node.(*ast.ObjectList)
	if !ok {
		return nil, errors.New("failed to parse policy: does not contain a root object")
	}

	if err := checkKeys(list, topLevelKeys); err != nil {
		return nil, fmt.Errorf("failed to parse policy: %w", err)
	}

	var top struct {
		Name string `hcl:"name"`
	}

	if err := hcl.DecodeObject(&top, list); err != nil {
		return nil, fmt.Errorf("failed to parse policy: %w", err)
	}

	p := &policy{name: name, raw: rules, modified: now}

	for _, item := range list.Filter("path").Items {
		key := "path"

		if len(item.Keys) > 0 {
			if name, ok := item.Keys[0].Token.Value().(string); ok {
				key = name
			}
		}

		r, skip, err := parseRule(nsPath, key, item, now)
		if err != nil {
			return nil, fmt.Errorf("failed to parse policy: path %q: %w", key, err)
		}

		if !skip {
			p.rules = append(p.rules, r)
		}
	}

	return p, nil
}

func parseHCL(rules string) (*ast.File, error) {
	if strings.HasPrefix(strings.TrimSpace(rules), "{") {
		return jsonparser.Parse([]byte(rules))
	}

	return hclparser.ParseDontErrorOnDuplicateKeys([]byte(rules))
}

func checkKeys(node ast.Node, valid []string) error {
	var list *ast.ObjectList

	switch n := node.(type) {
	case *ast.ObjectList:
		list = n
	case *ast.ObjectType:
		list = n.List
	default:
		return fmt.Errorf("cannot check HCL keys of type %T", n)
	}

	var problems []string

	for _, item := range list.Items {
		key, ok := item.Keys[0].Token.Value().(string)
		if !ok || !slices.Contains(valid, key) {
			problems = append(problems, fmt.Sprintf("invalid key %q on line %d", key, item.Assign.Line))
		}
	}

	if len(problems) == 0 {
		return nil
	}

	return errors.New(multiErrors(problems))
}

// multiErrors formats errors as go-multierror does.
func multiErrors(problems []string) string {
	var b strings.Builder

	if len(problems) == 1 {
		b.WriteString("1 error occurred:\n")
	} else {
		fmt.Fprintf(&b, "%d errors occurred:\n", len(problems))
	}

	for _, p := range problems {
		b.WriteString("\t* " + p + "\n")
	}

	b.WriteString("\n")

	return b.String()
}

func parseRule(nsPath, key string, item *ast.ObjectItem, now time.Time) (rule, bool, error) {
	r := rule{templated: strings.Contains(key, "{{")}

	if err := checkKeys(item.Val, pathKeys); err != nil {
		return r, false, err
	}

	var block pathBlock
	if err := hcl.DecodeObject(&block, item.Val); err != nil {
		return r, false, fmt.Errorf("path %q: %w", key, err)
	}

	path := strings.TrimPrefix(key, "/")

	if block.Expiration != "" {
		expiration, err := time.Parse(time.RFC3339, block.Expiration)
		if err != nil {
			return r, false, fmt.Errorf("path %q: invalid expiration time: %w", nsPath+path, err)
		}

		if now.After(expiration) {
			return r, true, nil
		}

		r.expiration = expiration
	}

	path = nsPath + path

	if strings.Contains(path, "+*") {
		return r, false, fmt.Errorf("path %q: invalid use of wildcards ('+*' is forbidden)", path)
	}

	r.segments = path == "+" || strings.Contains(path, "/+") || strings.HasPrefix(path, "+/")
	if before, ok := strings.CutSuffix(path, "*"); ok && !r.segments {
		path, r.prefix = before, true
	}

	r.path = path

	capabilities := block.Capabilities

	if block.Policy != "" {
		old, ok := oldPolicies[block.Policy]
		if !ok {
			return r, false, fmt.Errorf("path %q: invalid policy %q", key, block.Policy)
		}

		capabilities = append(capabilities, old...)
	}

	for _, c := range capabilities {
		bit, ok := capabilityBits[c]
		if !ok {
			return r, false, fmt.Errorf("path %q: invalid capability %q", key, c)
		}

		if bit == capDeny {
			r.perms.capabilities = capDeny

			break
		}

		r.perms.capabilities |= bit
	}

	r.perms.allowed = lowerKeys(block.AllowedParameters)
	r.perms.denied = lowerKeys(block.DeniedParameters)
	r.perms.required = block.Required

	var err error
	if r.perms.minWrap, err = wrapTTL(block.MinWrappingTTL); err != nil {
		return r, false, fmt.Errorf("error parsing min_wrapping_ttl: %w", err)
	}

	if r.perms.maxWrap, err = wrapTTL(block.MaxWrappingTTL); err != nil {
		return r, false, fmt.Errorf("error parsing max_wrapping_ttl: %w", err)
	}

	if r.perms.minWrap != 0 && r.perms.maxWrap != 0 && r.perms.maxWrap < r.perms.minWrap {
		return r, false, errors.New("max_wrapping_ttl cannot be less than min_wrapping_ttl")
	}

	return r, false, nil
}

func wrapTTL(value any) (time.Duration, error) {
	switch v := value.(type) {
	case nil:
		return 0, nil
	case int:
		return time.Duration(v) * time.Second, nil
	case string:
		return parseDuration(v)
	default:
		return 0, fmt.Errorf("unsupported duration %T", v)
	}
}

func lowerKeys(m map[string][]any) map[string][]any {
	if m == nil {
		return nil
	}

	out := make(map[string][]any, len(m))
	for k, v := range m {
		out[strings.ToLower(k)] = v
	}

	return out
}

// acl is the merged rules of a token's policies.
type acl struct {
	// root is set for the root policy: everything in this namespace and
	// below is allowed.
	root     *namespace
	exact    map[string]*permissions
	prefix   map[string]*permissions
	wildcard map[string]*permissions
}

// newACL merges the rules of policies that have not expired by now.
func newACL(policies []*policy, now time.Time) *acl {
	a := &acl{
		exact: map[string]*permissions{}, prefix: map[string]*permissions{}, wildcard: map[string]*permissions{},
	}

	for _, p := range policies {
		for _, r := range p.rules {
			if r.templated || (!r.expiration.IsZero() && now.After(r.expiration)) {
				continue
			}

			tree := a.exact

			switch {
			case r.segments:
				tree = a.wildcard
			case r.prefix:
				tree = a.prefix
			}

			existing, ok := tree[r.path]
			if !ok {
				perms := r.perms
				tree[r.path] = &perms

				continue
			}

			merge(existing, r.perms)
		}
	}

	return a
}

func merge(existing *permissions, add permissions) {
	switch {
	case existing.capabilities&capDeny != 0:
		return
	case add.capabilities&capDeny != 0:
		*existing = permissions{capabilities: capDeny}

		return
	}

	existing.capabilities |= add.capabilities

	if add.maxWrap > 0 && (existing.maxWrap == 0 || add.maxWrap < existing.maxWrap) {
		existing.maxWrap = add.maxWrap
	}

	if add.minWrap > 0 && (existing.minWrap == 0 || add.minWrap < existing.minWrap) {
		existing.minWrap = add.minWrap
	}

	existing.allowed = mergeParameters(existing.allowed, add.allowed)
	existing.denied = mergeParameters(existing.denied, add.denied)

	for _, r := range add.required {
		if !slices.Contains(existing.required, r) {
			existing.required = append(existing.required, r)
		}
	}
}

func mergeParameters(existing, add map[string][]any) map[string][]any {
	if len(add) == 0 {
		return existing
	}

	if existing == nil {
		existing = make(map[string][]any, len(add))
		for k, v := range add {
			existing[k] = slices.Clone(v)
		}

		return existing
	}

	for k, v := range add {
		current, ok := existing[k]
		if len(v) == 0 || (ok && len(current) == 0) {
			existing[k] = []any{}
		} else {
			existing[k] = append(slices.Clone(v), current...)
		}
	}

	return existing
}

// lookup finds the rule that decides path: an exact rule, else the most
// specific glob or segment-wildcard rule.
func (a *acl) lookup(path string, op operation) *permissions {
	if p, ok := a.exact[path]; ok {
		return p
	}

	if op == opList {
		if p, ok := a.exact[strings.TrimSuffix(path, "/")]; ok {
			return p
		}
	}

	if p := a.nonExact(path); p != nil {
		return p
	}

	if op == opList && strings.HasSuffix(path, "/") {
		return a.nonExact(strings.TrimSuffix(path, "/"))
	}

	return nil
}

type candidate struct {
	firstWildcard int
	prefix        bool
	wildcards     int
	path          string
	perms         *permissions
}

// lessSpecific orders candidates by OpenBao's priority rules.
func lessSpecific(a, b candidate) bool {
	switch {
	case a.firstWildcard != b.firstWildcard:
		return a.firstWildcard < b.firstWildcard
	case a.prefix != b.prefix:
		return a.prefix
	case a.wildcards != b.wildcards:
		return a.wildcards > b.wildcards
	case len(a.path) != len(b.path):
		return len(a.path) < len(b.path)
	default:
		return a.path < b.path
	}
}

func (a *acl) nonExact(path string) *permissions {
	var best *candidate

	consider := func(c candidate) {
		if best == nil || lessSpecific(*best, c) {
			best = &c
		}
	}

	longest, found := "", false

	for prefix := range a.prefix {
		if strings.HasPrefix(path, prefix) && (!found || len(prefix) > len(longest)) {
			longest, found = prefix, true
		}
	}

	if found {
		consider(candidate{firstWildcard: len(longest), prefix: true, path: longest, perms: a.prefix[longest]})
	}

	parts := strings.Split(path, "/")

	for full, perms := range a.wildcard {
		if c, ok := matchWildcard(full, parts); ok {
			c.perms = perms
			consider(c)
		}
	}

	if best == nil {
		return nil
	}

	return best.perms
}

func matchWildcard(full string, parts []string) (candidate, bool) {
	c := candidate{firstWildcard: strings.Index(full, "+")}

	pattern := full
	if before, ok := strings.CutSuffix(pattern, "*"); ok {
		c.prefix, pattern = true, before
	}

	c.path = pattern
	segments := strings.Split(pattern, "/")

	if len(parts) < len(segments) || (len(parts) > len(segments) && !c.prefix) {
		return c, false
	}

	for i, segment := range segments {
		switch {
		case segment == "+":
			c.wildcards++
		case segment == parts[i]:
		case c.prefix && i == len(segments)-1 && strings.HasPrefix(parts[i], segment):
		default:
			return c, false
		}
	}

	return c, true
}

// check is the ACL decision for one request.
type check struct {
	path    string
	op      operation
	data    fields
	wrapTTL time.Duration
	sudo    bool
	ns      *namespace
}

// sudo reports whether the ACL grants sudo on path, as OpenBao's sudo
// privilege check does.
func (a *acl) sudo(path string, ns *namespace) bool {
	if a.root != nil {
		return strings.HasPrefix(ns.path, a.root.path)
	}

	perms := a.lookup(path, opUpdate)

	return perms != nil && perms.capabilities&capSudo != 0
}

func (a *acl) allows(c check) bool {
	if a.root != nil {
		return strings.HasPrefix(c.ns.path, a.root.path)
	}

	perms := a.lookup(c.path, c.op)
	if perms == nil {
		return false
	}

	capabilities := perms.capabilities
	if c.sudo && capabilities&capSudo == 0 {
		return false
	}

	if capabilities&c.op.capability() == 0 {
		return false
	}

	if perms.maxWrap > 0 && (c.wrapTTL == 0 || c.wrapTTL > perms.maxWrap) {
		return false
	}

	if perms.minWrap > 0 && (c.wrapTTL == 0 || c.wrapTTL < perms.minWrap) {
		return false
	}

	if c.op != opRead && c.op != opUpdate && c.op != opCreate {
		return true
	}

	return parametersAllowed(perms, c.data)
}

func parametersAllowed(perms *permissions, data fields) bool {
	for _, r := range perms.required {
		if !data.has(strings.ToLower(r)) {
			return false
		}
	}

	if len(data) == 0 {
		return true
	}

	if len(perms.denied) > 0 {
		if _, all := perms.denied["*"]; all {
			return false
		}

		for parameter, value := range data {
			if values, ok := perms.denied[strings.ToLower(parameter)]; ok && valueIn(value, values) {
				return false
			}
		}
	}

	if len(perms.allowed) == 0 {
		return true
	}

	_, all := perms.allowed["*"]
	if all && len(perms.allowed) == 1 {
		return true
	}

	for parameter, value := range data {
		values, ok := perms.allowed[strings.ToLower(parameter)]
		if !ok && !all {
			return false
		}

		if ok && !valueIn(value, values) {
			return false
		}
	}

	return true
}

// valueIn compares a request value with a policy's listed values as
// OpenBao does: strings by glob, anything else by deep equality, so a JSON
// number never equals an HCL number.
func valueIn(value any, list []any) bool {
	if len(list) == 0 {
		return true
	}

	for _, item := range list {
		if item == nil || value == nil {
			if item == value {
				return true
			}

			continue
		}

		pattern, patternIsString := item.(string)
		text, valueIsString := value.(string)

		switch {
		case patternIsString && valueIsString:
			if globMatch(pattern, text) {
				return true
			}
		case reflect.DeepEqual(item, value):
			return true
		}
	}

	return false
}

func globMatch(pattern, value string) bool {
	if len(pattern) < 2 {
		return pattern == value
	}

	leading, trailing := strings.HasPrefix(pattern, "*"), strings.HasSuffix(pattern, "*")

	switch {
	case leading && trailing:
		return strings.Contains(value, pattern[1:len(pattern)-1])
	case leading:
		return strings.HasSuffix(value, pattern[1:])
	case trailing:
		return strings.HasPrefix(value, pattern[:len(pattern)-1])
	default:
		return pattern == value
	}
}
