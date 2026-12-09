package baomem

import (
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/puzpuzpuz/xsync/v4"
)

// token is a service token. Stored tokens are never modified: a change
// stores a copy.
type token struct {
	id          string
	accessor    string
	ns          *namespace
	parent      string
	policies    []string
	path        string
	displayName string
	meta        map[string]string
	entityID    string
	issued      time.Time
	creationTTL time.Duration
	// expire is when the token ends; zero for never.
	expire      time.Time
	explicitMax time.Duration
	period      time.Duration
	// numUses counts the uses left: 0 for unlimited, -1 once the last use
	// is spent and the token awaits revocation.
	numUses     int
	renewable   bool
	orphan      bool
	boundCIDRs  []netip.Prefix
	lastRenewal time.Time
	login       *roleLogin
}

func (t *token) isRoot() bool { return slices.Contains(t.policies, "root") }

func (c *core) store(t *token) {
	c.tokens.Store(t.id, t)
	c.accessors.Store(t.accessor, t.id)
}

// live answers the token with id when it may be used from remote now.
func (c *core) live(id string, now time.Time, remote netip.Addr) *token {
	t := c.valid(id, now)
	if t == nil || !allowed(t.boundCIDRs, remote) {
		return nil
	}

	return t
}

// valid answers the token with id when it is neither revoked nor expired.
func (c *core) valid(id string, now time.Time) *token {
	if id == "" {
		return nil
	}

	t, ok := c.tokens.Load(id)
	if !ok {
		return nil
	}

	if current, ok := c.namespaces.Load(t.ns.path); !ok || current != t.ns {
		return nil
	}

	if !t.expire.IsZero() && !now.Before(t.expire) {
		c.revoke(t.id)

		return nil
	}

	return t
}

// use spends one of the token's uses.
func (c *core) use(t *token) *token {
	used, _ := c.tokens.Compute(t.id, func(current *token, loaded bool) (*token, xsync.ComputeOp) {
		if !loaded || current.numUses < 0 {
			return nil, xsync.CancelOp
		}

		if current.numUses == 0 {
			return current, xsync.CancelOp
		}

		next := *current
		if next.numUses--; next.numUses == 0 {
			next.numUses = -1
		}

		return &next, xsync.UpdateOp
	})

	return used
}

// finishUse revokes a token whose last use the request spent.
func (c *core) finishUse(t *token) {
	if t != nil && t.numUses == -1 {
		c.revoke(t.id)
	}
}

// revoke revokes the token and every token it created, except orphans.
func (c *core) revoke(id string) {
	t, ok := c.tokens.LoadAndDelete(id)
	if !ok {
		return
	}

	c.accessors.Delete(t.accessor)

	var children []string

	c.tokens.Range(func(childID string, child *token) bool {
		if child.parent == id {
			children = append(children, childID)
		}

		return true
	})

	for _, child := range children {
		c.revoke(child)
	}
}

// tokenSpec is what a new token is made of.
type tokenSpec struct {
	ns          *namespace
	parent      string
	policies    []string
	path        string
	displayName string
	meta        map[string]string
	entityID    string
	ttl         time.Duration
	maxTTL      time.Duration
	explicitMax time.Duration
	period      time.Duration
	numUses     int
	renewable   bool
	orphan      bool
	boundCIDRs  []netip.Prefix
	// id is a custom token ID; empty for a generated one.
	id string
	// never issues a token that does not expire (a root token's child).
	never bool
	// login is the AppRole role the token logged in with.
	login *roleLogin
}

// roleLogin names the AppRole role a token logged in with: renewing the
// token needs the role to still exist.
type roleLogin struct {
	approle *approleEngine
	role    string
}

// issue creates and stores a token, and answers it with its lease.
func (c *core) issue(spec tokenSpec, now time.Time) (*token, []string, *apiError) {
	lease, warnings := leaseOf(spec.period, spec.ttl, spec.maxTTL, spec.explicitMax, 0)
	expire := now.Add(lease)

	if spec.never {
		lease, expire, warnings = 0, time.Time{}, nil
	}

	id := spec.id
	if id == "" {
		id = "s." + randomString(24) + spec.ns.suffix()
	}

	t := &token{
		id: id, accessor: randomString(24) + spec.ns.suffix(), ns: spec.ns, login: spec.login,
		parent: spec.parent, policies: spec.policies, path: spec.path, displayName: spec.displayName, meta: spec.meta,
		entityID: spec.entityID, issued: now, creationTTL: lease, expire: expire,
		explicitMax: spec.explicitMax, period: spec.period, numUses: spec.numUses, renewable: spec.renewable,
		orphan: spec.orphan, boundCIDRs: spec.boundCIDRs,
	}

	if _, loaded := c.tokens.LoadOrStore(t.id, t); loaded {
		return nil, nil, userError("cannot create a token with a duplicate ID")
	}

	c.accessors.Store(t.accessor, t.id)

	return t, warnings, nil
}

// leaseOf is a token's lease: its period, else its TTL, else the system's,
// capped by its max TTLs and by remaining, the time left before its
// explicit max TTL (0: not yet issued).
func leaseOf(period, ttl, maxTTL, explicitMax, remaining time.Duration) (time.Duration, []string) {
	lease := period
	if lease == 0 {
		lease = ttl
	}

	if lease == 0 {
		lease = systemMaxTTL
	}

	limit := systemMaxTTL
	if period > 0 {
		limit = 0
	}

	for _, cap := range []time.Duration{maxTTL, explicitMax, remaining} {
		if cap > 0 && (limit == 0 || cap < limit) {
			limit = cap
		}
	}

	if limit > 0 && lease > limit {
		warning := `TTL of "` + lease.String() + `" exceeded the effective max_ttl of "` + limit.String() +
			`"; TTL value is capped accordingly`

		return limit, []string{warning}
	}

	return lease, nil
}

func (t *token) auth(now time.Time) map[string]any {
	return map[string]any{
		"client_token": t.id, "accessor": t.accessor, "policies": t.policies, "token_policies": t.policies,
		"metadata": metadataValue(t.meta), "lease_duration": seconds(t.expire.Sub(now)), "renewable": t.renewable,
		"entity_id": t.entityID, "token_type": "service", "orphan": t.orphan, "mfa_requirement": nil,
		"num_uses": t.numUses,
	}
}

func metadataValue(meta map[string]string) any {
	if meta == nil {
		return nil
	}

	return meta
}

func (t *token) lookup(now time.Time, withID bool) map[string]any {
	data := map[string]any{
		"accessor": t.accessor, "creation_time": t.issued.Unix(), "creation_ttl": seconds(t.creationTTL),
		"display_name": t.displayName, "entity_id": t.entityID, "expire_time": nil,
		"explicit_max_ttl": seconds(t.explicitMax), "id": "", "issue_time": timeText(t.issued),
		"meta": metadataValue(t.meta), "num_uses": t.numUses, "orphan": t.orphan, "path": t.path,
		"policies": t.policies, "renewable": t.renewable, "ttl": 0, "type": "service",
	}

	if withID {
		data["id"] = t.id
	}

	if !t.expire.IsZero() {
		data["expire_time"] = timeText(t.expire)
		data["ttl"] = seconds(t.expire.Sub(now))
	}

	if len(t.boundCIDRs) > 0 {
		data["bound_cidrs"] = hostCIDRs(t.boundCIDRs)
	}

	if t.period > 0 {
		data["period"] = seconds(t.period)
	}

	if !t.lastRenewal.IsZero() {
		data["last_renewal"] = timeText(t.lastRenewal)
		data["last_renewal_time"] = t.lastRenewal.Unix()
	}

	return data
}

var displayNameUnsafe = regexp.MustCompile(`[^a-zA-Z0-9-]`)

// sanitizePolicies lowercases, sorts and deduplicates policy names, adding
// default unless told not to or the root policy is among them.
func sanitizePolicies(names []string, addDefault bool) []string {
	out := make([]string, 0, len(names)+1)

	for _, name := range names {
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			out = append(out, name)
		}
	}

	if addDefault && !slices.Contains(out, "root") {
		out = append(out, "default")
	}

	slices.Sort(out)

	return slices.Compact(out)
}

func (c *core) tokenRoute(r *request) *route {
	if rt := tokenGap(r); rt != nil {
		return rt
	}

	switch r.rest {
	case "create", "create-orphan":
		return &route{handle: c.createToken}
	case "lookup-self":
		return &route{handle: func(r *request) (*reply, *apiError) {
			if r.op != opRead && r.op != opUpdate {
				return nil, errUnsupportedOperation
			}

			return &reply{data: r.token.lookup(r.now, true)}, nil
		}}
	case "lookup":
		return &route{handle: c.lookupToken}
	case "lookup-accessor":
		return &route{handle: c.lookupAccessor}
	case "renew-self", "renew":
		return &route{handle: c.renewToken}
	case "revoke-self":
		return &route{handle: func(r *request) (*reply, *apiError) {
			if r.token != nil {
				c.revoke(r.token.id)
			}

			return &reply{}, nil
		}}
	case "revoke", "revoke-accessor":
		return &route{handle: c.revokeToken}
	default:
		return &route{handle: func(*request) (*reply, *apiError) { return nil, errUnsupportedPath }}
	}
}

func (c *core) createToken(r *request) (*reply, *apiError) {
	if r.op != opUpdate {
		return nil, errUnsupportedOperation
	}

	parent := r.token
	if parent.numUses < 0 {
		return nil, userError("parent token lookup failed: no parent found")
	}

	if parent.numUses > 0 {
		return nil, userError("restricted use token cannot generate child tokens")
	}

	sudo := c.aclOf(parent, r.now).sudo(r.ns.path+r.path, r.ns)

	names, failure := r.data.list("policies")
	if failure != nil {
		return nil, failure
	}

	if r.ns != parent.ns {
		if !sudo {
			return nil, userError("root or sudo privileges required to directly generate a token in a child namespace")
		}

		if slices.Contains(names, "root") {
			return nil, userError("root tokens may not be created from a parent namespace")
		}
	}

	spec := tokenSpec{ns: r.ns, parent: parent.id, path: r.path, displayName: "token"}

	if failure := spec.parse(r.data, sudo, r.ns == r.c.root); failure != nil {
		return nil, failure
	}

	if spec.policies, failure = childPolicies(r.data, names, parent, sudo, r.ns != parent.ns); failure != nil {
		return nil, failure
	}

	if slices.Contains(spec.policies, "root") && !parent.isRoot() {
		return nil, userError("root tokens may not be created without parent token being root")
	}

	orphan, failure := r.data.boolean("no_parent", false)
	if failure != nil {
		return nil, failure
	}

	if orphan && !sudo {
		return nil, userError("root or sudo privileges required to create orphan token")
	}

	spec.orphan = orphan || r.rest == "create-orphan"
	if spec.orphan {
		spec.parent = ""
	} else {
		spec.entityID, spec.boundCIDRs = parent.entityID, parent.boundCIDRs
	}

	if failure := spec.lifetime(r.data, sudo); failure != nil {
		return nil, failure
	}

	if spec.period == 0 && spec.ttl == 0 && spec.explicitMax == 0 && slices.Contains(spec.policies, "root") {
		if !parent.expire.IsZero() {
			return nil, userError("expiring root tokens cannot create non-expiring root tokens")
		}

		spec.never, spec.renewable, spec.boundCIDRs = true, false, nil
	}

	t, warnings, failure := c.issue(spec, r.now)
	if failure != nil {
		return nil, failure
	}

	if spec.id != "" {
		warnings = append(warnings, "Supplying a custom ID for the token uses the weaker SHA1 hashing instead of "+
			"the more secure SHA2-256 HMAC for token obfuscation. SHA1 hashed tokens on the wire leads to less "+
			"secure lookups.")
	}

	return &reply{auth: t.auth(r.now), warnings: warnings}, nil
}

// parse reads a token creation's type, uses, metadata, display name and
// custom ID.
func (spec *tokenSpec) parse(data fields, sudo, rootNamespace bool) *apiError {
	kind, failure := data.text("type")

	switch {
	case failure != nil:
		return failure
	case kind == "batch":
		return notImplemented("batch tokens")
	case kind != "" && kind != "service":
		return userError("invalid 'token_type' value")
	}

	if spec.numUses, failure = data.integer("num_uses", 0); failure != nil {
		return failure
	}

	if spec.numUses < 0 {
		return userError("number of uses cannot be negative")
	}

	if spec.meta, failure = data.metadata("meta"); failure != nil {
		return failure
	}

	name, failure := data.text("display_name")
	if failure != nil {
		return failure
	}

	if name != "" {
		spec.displayName = strings.TrimSuffix(displayNameUnsafe.ReplaceAllString("token-"+name, "-"), "-")
	}

	if spec.id, failure = data.text("id"); failure != nil || spec.id == "" {
		return failure
	}

	switch {
	case !sudo:
		return userError("root or sudo privileges required to specify token id")
	case !rootNamespace:
		return userError("token IDs can only be manually specified in the root namespace")
	default:
		return nil
	}
}

// childPolicies resolves a new token's policies as OpenBao does: across
// namespaces and for sudo any set, default added unless refused; otherwise
// a subset of the parent's, with default only when the parent has it.
func childPolicies(data fields, names []string, parent *token, sudo, otherNamespace bool) ([]string, *apiError) {
	noDefault, failure := data.boolean("no_default_policy", false)
	if failure != nil {
		return nil, failure
	}

	addDefault := false

	switch {
	case otherNamespace:
		addDefault = !noDefault
	case len(names) == 0:
		names = parent.policies
	case !sudo:
		for _, name := range sanitizePolicies(names, false) {
			if !slices.Contains(parent.policies, name) {
				return nil, userError("child policies must be subset of parent")
			}
		}

		addDefault = !noDefault && slices.Contains(parent.policies, "default")
	default:
		addDefault = !noDefault
	}

	policies := sanitizePolicies(names, addDefault)
	if noDefault {
		policies = slices.DeleteFunc(policies, func(name string) bool { return name == "default" })
	}

	return policies, nil
}

// lifetime reads a token creation's TTL, explicit max TTL, period and
// renewability.
func (spec *tokenSpec) lifetime(data fields, sudo bool) *apiError {
	var failure *apiError

	for _, field := range []struct {
		key    string
		target *time.Duration
	}{{"explicit_max_ttl", &spec.explicitMax}, {"period", &spec.period}, {"ttl", &spec.ttl}} {
		if *field.target, failure = data.duration(field.key); failure != nil {
			return failure
		}

		if *field.target < 0 {
			return userError("%s must be positive", field.key)
		}
	}

	if spec.period > 0 && !sudo {
		return userError("root or sudo privileges required to create periodic token")
	}

	spec.renewable, failure = data.boolean("renewable", true)

	return failure
}

func (c *core) lookupToken(r *request) (*reply, *apiError) {
	id, failure := r.data.text("token")
	if failure != nil {
		return nil, failure
	}

	t := c.valid(id, r.now)
	if t == nil {
		return nil, &apiError{status: http.StatusForbidden, messages: []string{"bad token"}}
	}

	return &reply{data: t.lookup(r.now, true)}, nil
}

func (c *core) lookupAccessor(r *request) (*reply, *apiError) {
	accessor, failure := r.data.text("accessor")
	if failure != nil {
		return nil, failure
	}

	if accessor == "" {
		return nil, userError("%s", multi("missing accessor"))
	}

	if failure := c.sameNamespace(r, accessor); failure != nil {
		return nil, failure
	}

	id, ok := c.accessors.Load(accessor)
	if !ok {
		return nil, userError("%s", multi("invalid accessor"))
	}

	t, ok := c.tokens.Load(id)
	if !ok {
		return nil, userError("%s", multi("invalid accessor"))
	}

	return &reply{data: t.lookup(r.now, false)}, nil
}

func (c *core) renewToken(r *request) (*reply, *apiError) {
	target := r.token
	if r.rest == "renew-self" && target.numUses < 0 {
		return nil, userError("token not found")
	}

	if r.rest == "renew" {
		id, failure := r.data.text("token")
		if failure != nil {
			return nil, failure
		}

		if target = c.live(id, r.now, r.remote); target == nil {
			return nil, userError("invalid token")
		}
	}

	if login := target.login; login != nil {
		if _, ok := login.approle.roles.Load(login.role); !ok {
			return nil, internalError("failed to renew entry: role %q does not exist during renewal", login.role)
		}
	}

	if !target.renewable {
		return nil, userError("invalid lease ID")
	}

	increment, failure := r.data.duration("increment")
	if failure != nil {
		return nil, failure
	}

	ttl := increment
	if ttl == 0 {
		ttl = target.creationTTL
	}

	var remaining time.Duration
	if target.explicitMax > 0 {
		remaining = target.issued.Add(target.explicitMax).Sub(r.now)
	}

	if target.period == 0 {
		if untilMax := target.issued.Add(systemMaxTTL).Sub(r.now); remaining == 0 || untilMax < remaining {
			remaining = untilMax
		}
	}

	lease, warnings := leaseOf(target.period, ttl, 0, 0, remaining.Truncate(time.Second))

	renewed, _ := c.tokens.Compute(target.id, func(current *token, loaded bool) (*token, xsync.ComputeOp) {
		if !loaded {
			return nil, xsync.CancelOp
		}

		next := *current
		next.expire, next.lastRenewal = r.now.Add(lease), r.now

		return &next, xsync.UpdateOp
	})
	if renewed == nil {
		return nil, userError("invalid token")
	}

	return &reply{auth: renewed.auth(r.now), warnings: warnings}, nil
}

func (c *core) revokeToken(r *request) (*reply, *apiError) {
	if r.rest == "revoke-accessor" {
		accessor, failure := r.data.text("accessor")
		if failure != nil {
			return nil, failure
		}

		if accessor == "" {
			return nil, userError("%s", multi("missing accessor"))
		}

		if failure := c.sameNamespace(r, accessor); failure != nil {
			return nil, failure
		}

		id, ok := c.accessors.Load(accessor)
		if !ok {
			return &reply{warnings: []string{"No token found with this accessor"}}, nil
		}

		c.revoke(id)

		return &reply{}, nil
	}

	id, failure := r.data.text("token")
	if failure != nil {
		return nil, failure
	}

	c.revoke(id)

	return &reply{}, nil
}

// revokeLogins revokes the tokens an auth method mounted at path (such as
// "auth/approle/") issued in ns, as disabling the method does.
func (c *core) revokeLogins(ns *namespace, path string) {
	var issued []string

	c.tokens.Range(func(id string, t *token) bool {
		if t.ns == ns && strings.HasPrefix(t.path, path) {
			issued = append(issued, id)
		}

		return true
	})

	for _, id := range issued {
		c.revoke(id)
	}
}

// sameNamespace refuses an accessor of a token in another existing
// namespace: its suffix names its namespace, and an accessor without one
// belongs to the root namespace. A deleted namespace's tokens are revoked, so
// their accessors are simply unknown.
func (c *core) sameNamespace(r *request, accessor string) *apiError {
	refused := internalError("cannot lookup token in different namespace")

	dot := strings.LastIndex(accessor, ".")
	if dot < 0 {
		if r.ns != c.root {
			return refused
		}

		return nil
	}

	id := accessor[dot+1:]
	found := false

	c.namespaces.Range(func(_ string, ns *namespace) bool {
		found = ns.id == id

		return !found
	})

	if found && id != r.ns.id {
		return refused
	}

	return nil
}
