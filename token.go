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
}

// issue creates and stores a token, and answers it with its lease.
func (c *core) issue(spec tokenSpec, now time.Time) (*token, []string) {
	lease, warnings := leaseOf(spec.period, spec.ttl, spec.maxTTL, spec.explicitMax, 0)

	t := &token{
		id: "s." + randomString(24) + spec.ns.suffix(), accessor: randomString(24) + spec.ns.suffix(), ns: spec.ns,
		parent: spec.parent, policies: spec.policies, path: spec.path, displayName: spec.displayName, meta: spec.meta,
		entityID: spec.entityID, issued: now, creationTTL: lease, expire: now.Add(lease),
		explicitMax: spec.explicitMax, period: spec.period, numUses: spec.numUses, renewable: spec.renewable,
		orphan: spec.orphan, boundCIDRs: spec.boundCIDRs,
	}
	c.store(t)

	return t, warnings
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

	names, failure := r.data.list("policies")
	if failure != nil {
		return nil, failure
	}

	if !r.data.has("policies") {
		names = parent.policies
	}

	noDefault, failure := r.data.boolean("no_default_policy", false)
	if failure != nil {
		return nil, failure
	}

	policies := sanitizePolicies(names, !noDefault)

	if !parent.isRoot() {
		for _, name := range policies {
			if name != "default" && !slices.Contains(parent.policies, name) {
				return nil, userError("child policies must be subset of parent")
			}
		}
	}

	kind, failure := r.data.text("type")
	if failure != nil {
		return nil, failure
	}

	if kind == "batch" {
		return nil, notImplemented("batch tokens")
	}

	spec := tokenSpec{ns: r.ns, parent: parent.id, policies: policies, path: r.path, displayName: "token"}

	name, failure := r.data.text("display_name")
	if failure != nil {
		return nil, failure
	}

	if name != "" {
		spec.displayName = "token-" + displayNameUnsafe.ReplaceAllString(name, "-")
	}

	orphan, failure := r.data.boolean("no_parent", false)
	if failure != nil {
		return nil, failure
	}

	spec.orphan = orphan || r.rest == "create-orphan"
	if spec.orphan {
		spec.parent = ""
	}

	if spec.meta, failure = r.data.metadata("meta"); failure != nil {
		return nil, failure
	}

	if spec.ttl, failure = r.data.duration("ttl"); failure != nil {
		return nil, failure
	}

	if spec.explicitMax, failure = r.data.duration("explicit_max_ttl"); failure != nil {
		return nil, failure
	}

	if spec.period, failure = r.data.duration("period"); failure != nil {
		return nil, failure
	}

	if spec.numUses, failure = r.data.integer("num_uses", 0); failure != nil {
		return nil, failure
	}

	if spec.numUses < 0 {
		return nil, userError("number of uses cannot be negative")
	}

	if spec.renewable, failure = r.data.boolean("renewable", true); failure != nil {
		return nil, failure
	}

	t, warnings := c.issue(spec, r.now)

	return &reply{auth: t.auth(r.now), warnings: warnings}, nil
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

	id, ok := c.accessors.Load(accessor)
	if !ok {
		return nil, userError("invalid accessor")
	}

	t, ok := c.tokens.Load(id)
	if !ok {
		return nil, userError("invalid accessor")
	}

	return &reply{data: t.lookup(r.now, false)}, nil
}

func (c *core) renewToken(r *request) (*reply, *apiError) {
	target := r.token

	if r.rest == "renew" {
		id, failure := r.data.text("token")
		if failure != nil {
			return nil, failure
		}

		if target = c.live(id, r.now, r.remote); target == nil {
			return nil, userError("invalid token")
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

		if id, ok := c.accessors.Load(accessor); ok {
			c.revoke(id)
		}

		return &reply{}, nil
	}

	id, failure := r.data.text("token")
	if failure != nil {
		return nil, failure
	}

	c.revoke(id)

	return &reply{}, nil
}
