package baomem

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/puzpuzpuz/xsync/v4"
)

// approleEngine is one AppRole auth mount.
type approleEngine struct {
	roles     *xsync.Map[string, *role]
	roleIDs   *xsync.Map[string, string]
	secrets   *xsync.Map[string, *secretID]
	accessors *xsync.Map[string, string]
}

func newApprole() *approleEngine {
	return &approleEngine{
		roles:     xsync.NewMap[string, *role](),
		roleIDs:   xsync.NewMap[string, string](),
		secrets:   xsync.NewMap[string, *secretID](),
		accessors: xsync.NewMap[string, string](),
	}
}

// role is an AppRole role. Stored roles are never modified.
type role struct {
	name           string
	roleID         string
	entityID       string
	bindSecretID   bool
	secretCIDRs    []string
	secretNumUses  int
	secretTTL      time.Duration
	localSecretIDs bool
	tokenPolicies  []string
	noDefault      bool
	tokenType      string
	tokenTTL       time.Duration
	tokenMaxTTL    time.Duration
	tokenPeriod    time.Duration
	tokenExplicit  time.Duration
	tokenNumUses   int
	tokenCIDRs     []netip.Prefix
	strictlyBindIP bool
}

// secretID is an issued secret ID. Stored entries are never modified.
type secretID struct {
	id         string
	accessor   string
	role       string
	numUses    int
	created    time.Time
	expire     time.Time
	cidrs      []string
	tokenCIDRs []netip.Prefix
	metadata   map[string]string
}

func (s *secretID) live(now time.Time) bool { return s.expire.IsZero() || now.Before(s.expire) }

func prefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))

	for _, item := range raw {
		if prefix, err := netip.ParsePrefix(item); err == nil {
			out = append(out, prefix)
		} else if addr, err := netip.ParseAddr(item); err == nil {
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}

	return out
}

var errInvalidLogin = userError("invalid role or secret ID")

func (a *approleEngine) route(r *request) *route {
	parts := strings.Split(r.rest, "/")
	if rt := approleGap(r, parts); rt != nil {
		return rt
	}

	switch {
	case r.rest == "login":
		return &route{unauthenticated: true, handle: a.login}
	case r.rest == "role" || r.rest == "role/":
		return &route{handle: a.listRoles}
	case len(parts) < 2 || parts[0] != "role" || parts[1] == "":
		return &route{handle: func(*request) (*reply, *apiError) { return nil, errUnsupportedPath }}
	}

	name := strings.ToLower(parts[1])

	switch strings.Join(parts[2:], "/") {
	case "":
		return &route{
			handle: func(r *request) (*reply, *apiError) { return a.role(r, name) },
			exists: func(*request) bool {
				_, ok := a.roles.Load(name)

				return ok
			},
		}
	case "role-id":
		return &route{handle: func(r *request) (*reply, *apiError) { return a.roleID(r, name) }}
	case "secret-id", "secret-id/":
		return &route{handle: func(r *request) (*reply, *apiError) { return a.secretID(r, name) }}
	case "secret-id/lookup", "secret-id/destroy", "secret-id-accessor/lookup", "secret-id-accessor/destroy":
		action := strings.Join(parts[2:], "/")

		return &route{handle: func(r *request) (*reply, *apiError) { return a.secretAction(r, name, action) }}
	default:
		return &route{handle: func(*request) (*reply, *apiError) { return nil, errUnsupportedPath }}
	}
}

func (a *approleEngine) listRoles(r *request) (*reply, *apiError) {
	if r.op != opList {
		return nil, errUnsupportedOperation
	}

	var keys []string

	a.roles.Range(func(name string, _ *role) bool {
		keys = append(keys, name)

		return true
	})

	if len(keys) == 0 {
		return nil, errNotFound
	}

	slices.Sort(keys)

	return &reply{data: map[string]any{"keys": keys}}, nil
}

func (a *approleEngine) role(r *request, name string) (*reply, *apiError) {
	switch r.op {
	case opRead:
		current, ok := a.roles.Load(name)
		if !ok {
			return nil, errNotFound
		}

		return &reply{data: current.data()}, nil
	case opDelete:
		if current, ok := a.roles.LoadAndDelete(name); ok {
			a.roleIDs.Delete(current.roleID)
			a.secrets.Range(func(id string, s *secretID) bool {
				if s.role == name {
					a.secrets.Delete(id)
					a.accessors.Delete(s.accessor)
				}

				return true
			})
		}

		return &reply{}, nil
	case opUpdate, opCreate:
		return a.writeRole(r, name)
	default:
		return nil, errUnsupportedOperation
	}
}

func (rl *role) data() map[string]any {
	return map[string]any{
		"bind_secret_id": rl.bindSecretID, "local_secret_ids": rl.localSecretIDs,
		"secret_id_bound_cidrs": nonNil(rl.secretCIDRs), "secret_id_num_uses": rl.secretNumUses,
		"secret_id_ttl": seconds(rl.secretTTL), "token_bound_cidrs": hostCIDRs(rl.tokenCIDRs),
		"token_explicit_max_ttl": seconds(rl.tokenExplicit), "token_max_ttl": seconds(rl.tokenMaxTTL),
		"token_no_default_policy": rl.noDefault, "token_num_uses": rl.tokenNumUses,
		"token_period": seconds(rl.tokenPeriod), "token_policies": nonNil(rl.tokenPolicies),
		"token_strictly_bind_ip": rl.strictlyBindIP, "token_ttl": seconds(rl.tokenTTL), "token_type": rl.tokenType,
	}
}

func nonNil(list []string) []string {
	if list == nil {
		return []string{}
	}

	return list
}

func (a *approleEngine) writeRole(r *request, name string) (*reply, *apiError) {
	next := role{name: name, bindSecretID: true, tokenType: "default", roleID: randomUUID(), entityID: randomUUID()}
	if current, ok := a.roles.Load(name); ok {
		next = *current
	}

	if failure := next.apply(r.data); failure != nil {
		return nil, failure
	}

	if failure := next.validate(); failure != nil {
		return nil, failure
	}

	if !next.bindSecretID && len(next.secretCIDRs) == 0 && len(next.tokenCIDRs) == 0 {
		return nil, userError("at least one constraint should be enabled on the role")
	}

	if id, ok := a.roleIDs.Load(next.roleID); ok && id != name {
		return nil, userError("role_id already in use")
	}

	if previous, loaded := a.roles.LoadAndStore(name, &next); loaded && previous.roleID != next.roleID {
		a.roleIDs.Delete(previous.roleID)
	}

	a.roleIDs.Store(next.roleID, name)

	return &reply{}, nil
}

// apply sets the role's parameters present in data.
func (rl *role) apply(data fields) *apiError {
	var failure *apiError

	set := func(f func() *apiError) {
		if failure == nil {
			failure = f()
		}
	}

	for _, key := range []string{"token_policies", "policies"} {
		if data.has(key) {
			set(func() (e *apiError) { rl.tokenPolicies, e = data.list(key); return e })

			rl.tokenPolicies = sanitizePolicies(rl.tokenPolicies, false)
		}
	}

	booleans := map[string]*bool{
		"bind_secret_id": &rl.bindSecretID, "token_no_default_policy": &rl.noDefault,
		"local_secret_ids": &rl.localSecretIDs, "token_strictly_bind_ip": &rl.strictlyBindIP,
	}
	for key, target := range booleans {
		if data.has(key) {
			set(func() (e *apiError) { *target, e = data.boolean(key, false); return e })
		}
	}

	durations := map[string]*time.Duration{
		"secret_id_ttl": &rl.secretTTL, "token_ttl": &rl.tokenTTL, "token_max_ttl": &rl.tokenMaxTTL,
		"token_period": &rl.tokenPeriod, "period": &rl.tokenPeriod, "token_explicit_max_ttl": &rl.tokenExplicit,
	}
	for key, target := range durations {
		if data.has(key) {
			set(func() (e *apiError) { *target, e = data.duration(key); return e })
		}
	}

	integers := map[string]*int{"secret_id_num_uses": &rl.secretNumUses, "token_num_uses": &rl.tokenNumUses}
	for key, target := range integers {
		if data.has(key) {
			set(func() (e *apiError) { *target, e = data.integer(key, 0); return e })
		}
	}

	if data.has("secret_id_bound_cidrs") {
		set(func() (e *apiError) {
			rl.secretCIDRs, e = data.blocks("secret_id_bound_cidrs", "")

			return e
		})
	}

	if data.has("token_bound_cidrs") {
		set(func() (e *apiError) { rl.tokenCIDRs, e = data.cidrs("token_bound_cidrs"); return e })
	}

	if data.has("token_type") {
		set(func() *apiError {
			kind, e := data.text("token_type")
			switch kind {
			case "default", "service", "default-service":
				rl.tokenType = kind
			case "batch", "default-batch":
				return notImplemented("batch tokens")
			default:
				return userError("invalid 'token_type' value %q", kind)
			}

			return e
		})
	}

	if data.has("role_id") {
		set(func() (e *apiError) { rl.roleID, e = data.text("role_id"); return e })
	}

	return failure
}

func (a *approleEngine) roleID(r *request, name string) (*reply, *apiError) {
	current, ok := a.roles.Load(name)

	switch r.op {
	case opRead:
		if !ok {
			return nil, errNotFound
		}

		return &reply{data: map[string]any{"role_id": current.roleID}}, nil
	case opUpdate, opCreate:
		if !ok {
			return nil, userError("role %q does not exist", name)
		}

		return a.writeRole(r, name)
	default:
		return nil, errUnsupportedOperation
	}
}

func (a *approleEngine) secretID(r *request, name string) (*reply, *apiError) {
	current, ok := a.roles.Load(name)

	switch r.op {
	case opList:
		var keys []string

		a.secrets.Range(func(_ string, s *secretID) bool {
			if s.role == name {
				keys = append(keys, s.accessor)
			}

			return true
		})

		if len(keys) == 0 {
			return nil, errNotFound
		}

		slices.Sort(keys)

		return &reply{data: map[string]any{"keys": keys}}, nil
	case opUpdate, opCreate:
	default:
		return nil, errUnsupportedOperation
	}

	if !ok {
		return nil, &apiError{
			status:   http.StatusNotFound,
			messages: []string{fmt.Sprintf("role %q does not exist", name)},
		}
	}

	if !current.bindSecretID {
		return nil, userError("bind_secret_id is not set on the role")
	}

	s := &secretID{
		id: randomUUID(), accessor: randomUUID(), role: name, numUses: current.secretNumUses, created: r.now,
	}

	var failure *apiError

	if s.cidrs, failure = cidrSubset(r.data, "cidr_list", "", current.secretCIDRs); failure != nil {
		return nil, failure
	}

	tokenCIDRs, failure := cidrSubset(r.data, "token_bound_cidrs", "token ", hostCIDRs(current.tokenCIDRs))
	if failure != nil {
		return nil, failure
	}

	s.tokenCIDRs = prefixes(tokenCIDRs)

	if r.data.has("num_uses") {
		if s.numUses, failure = r.data.integer("num_uses", 0); failure != nil {
			return nil, failure
		}

		if s.numUses < 0 {
			return nil, userError("num_uses cannot be negative")
		}

		if current.secretNumUses > 0 && (s.numUses == 0 || s.numUses > current.secretNumUses) {
			return nil, userError("num_uses cannot be higher than the role's secret_id_num_uses")
		}
	}

	ttl := current.secretTTL

	if r.data.has("ttl") {
		if ttl, failure = r.data.duration("ttl"); failure != nil {
			return nil, failure
		}

		if current.secretTTL > 0 && (ttl == 0 || ttl > current.secretTTL) {
			return nil, userError("ttl cannot be longer than the role's secret_id_ttl")
		}
	}

	if ttl > 0 {
		s.expire = r.now.Add(ttl)
	}

	if s.metadata, failure = r.data.metadata("metadata"); failure != nil {
		return nil, failure
	}

	a.secrets.Store(s.id, s)
	a.accessors.Store(s.accessor, s.id)

	return &reply{data: map[string]any{
		"secret_id": s.id, "secret_id_accessor": s.accessor, "secret_id_num_uses": s.numUses,
		"secret_id_ttl": seconds(ttl),
	}}, nil
}

func (a *approleEngine) secretAction(r *request, name, action string) (*reply, *apiError) {
	if r.op != opUpdate && r.op != opCreate {
		return nil, errUnsupportedOperation
	}

	var (
		s     *secretID
		found bool
	)

	byAccessor := strings.HasPrefix(action, "secret-id-accessor/")
	if byAccessor {
		accessor, failure := r.data.text("secret_id_accessor")
		if failure != nil {
			return nil, failure
		}

		if id, ok := a.accessors.Load(accessor); ok {
			s, found = a.secrets.Load(id)
		}

		if !found || s.role != name {
			message := "failed to find accessor entry for secret_id_accessor: \"" + accessor + "\""
			if strings.HasSuffix(action, "/lookup") {
				return &reply{status: http.StatusNotFound, data: map[string]any{"error": message}}, nil
			}

			return nil, internalError("%s", message)
		}
	} else {
		id, failure := r.data.text("secret_id")
		if failure != nil {
			return nil, failure
		}

		if s, found = a.secrets.Load(id); !found || s.role != name {
			return &reply{}, nil
		}
	}

	if strings.HasSuffix(action, "/destroy") {
		a.secrets.Delete(s.id)
		a.accessors.Delete(s.accessor)

		return &reply{}, nil
	}

	expiration := "0001-01-01T00:00:00Z"
	if !s.expire.IsZero() {
		expiration = timeText(s.expire)
	}

	var ttl time.Duration
	if !s.expire.IsZero() {
		ttl = s.expire.Sub(s.created)
	}

	return &reply{data: map[string]any{
		"cidr_list": nonNil(s.cidrs), "creation_time": timeText(s.created), "expiration_time": expiration,
		"last_updated_time": timeText(s.created), "metadata": s.metadata, "secret_id_accessor": s.accessor,
		"secret_id_num_uses": s.numUses, "secret_id_ttl": seconds(ttl), "token_bound_cidrs": hostCIDRs(s.tokenCIDRs),
	}}, nil
}

func (a *approleEngine) login(r *request) (*reply, *apiError) {
	if r.op != opUpdate && r.op != opCreate {
		return nil, errUnsupportedOperation
	}

	roleID, failure := r.data.text("role_id")
	if failure != nil {
		return nil, failure
	}

	if roleID == "" {
		return nil, &apiError{status: http.StatusInternalServerError, messages: []string{"missing role_id"}}
	}

	name, ok := a.roleIDs.Load(roleID)
	if !ok {
		return nil, errInvalidLogin
	}

	current, ok := a.roles.Load(name)
	if !ok {
		return nil, errInvalidLogin
	}

	var secret *secretID

	if current.bindSecretID {
		id, failure := r.data.text("secret_id")
		if failure != nil {
			return nil, failure
		}

		if id == "" {
			return nil, userError("missing secret_id")
		}

		if secret, ok = a.secrets.Load(id); !ok || secret.role != name || !secret.live(r.now) {
			return nil, errInvalidLogin
		}
	}

	meta := map[string]string{"role_name": name}
	tokenCIDRs := current.tokenCIDRs

	if secret != nil {
		if !allowed(prefixes(secret.cidrs), r.remote) {
			if secret.numUses == 0 {
				return nil, userError("source address %q unauthorized through CIDR restrictions on the secret ID",
					r.remote.String())
			}

			return nil, userError("source address %q unauthorized by CIDR restrictions on the secret ID: %s",
				r.remote.String(), "%!w(<nil>)")
		}
	}

	if !allowed(prefixes(current.secretCIDRs), r.remote) {
		return nil, userError("source address %q unauthorized by CIDR restrictions on the role: %s", r.remote.String(),
			"%!w(<nil>)")
	}

	if secret != nil {
		if !a.spend(secret.id) {
			return nil, errInvalidLogin
		}

		for k, v := range secret.metadata {
			meta[k] = v
		}

		if len(secret.tokenCIDRs) > 0 {
			tokenCIDRs = secret.tokenCIDRs
		}
	}

	source := strings.TrimSuffix(strings.TrimPrefix(r.ns.path+r.mountPath, "auth/"), "/")

	t, warnings, failure := r.c.issue(tokenSpec{
		ns: r.ns, policies: sanitizePolicies(current.tokenPolicies, !current.noDefault), path: r.path,
		displayName: strings.ReplaceAll(source, "/", "-"), meta: meta, entityID: current.entityID,
		ttl: current.tokenTTL, maxTTL: current.tokenMaxTTL, explicitMax: current.tokenExplicit,
		period: current.tokenPeriod, numUses: current.tokenNumUses, renewable: true, orphan: true,
		boundCIDRs: tokenCIDRs, login: &roleLogin{approle: a, role: name},
	}, r.now)
	if failure != nil {
		return nil, failure
	}

	return &reply{auth: t.auth(r.now), warnings: warnings}, nil
}

// spend uses one of a secret ID's logins, removing it with its last.
func (a *approleEngine) spend(id string) bool {
	spent := false

	a.secrets.Compute(id, func(current *secretID, loaded bool) (*secretID, xsync.ComputeOp) {
		if !loaded {
			return nil, xsync.CancelOp
		}

		spent = true

		switch current.numUses {
		case 0:
			return current, xsync.CancelOp
		case 1:
			a.accessors.Delete(current.accessor)

			return nil, xsync.DeleteOp
		default:
			next := *current
			next.numUses--

			return &next, xsync.UpdateOp
		}
	})

	return spent
}

// validate refuses settings OpenBao refuses.
func (rl *role) validate() *apiError {
	switch {
	case rl.secretNumUses < 0:
		return userError("secret_id_num_uses cannot be negative")
	case rl.tokenNumUses < 0:
		return userError("'token_num_uses' cannot be negative")
	case rl.tokenTTL < 0:
		return userError("'token_ttl' cannot be negative")
	case rl.tokenMaxTTL < 0:
		return userError("'token_max_ttl' cannot be negative")
	case rl.tokenPeriod < 0:
		return userError("'token_period' cannot be negative")
	case rl.tokenExplicit < 0:
		return userError("'token_explicit_max_ttl' cannot be negative")
	case rl.tokenTTL > 0 && rl.tokenMaxTTL > 0 && rl.tokenTTL > rl.tokenMaxTTL:
		return userError("'token_ttl' cannot be greater than 'token_max_ttl'")
	default:
		return nil
	}
}

// cidrSubset reads a secret ID's CIDR list from key, which must lie within
// the role's blocks when the role has any. As in OpenBao, a role block
// without a prefix length (a single host, IPv6 included) is read as /32.
func cidrSubset(data fields, key, kind string, role []string) ([]string, *apiError) {
	blocks, failure := data.blocks(key, kind)
	if failure != nil || len(blocks) == 0 || len(role) == 0 {
		return blocks, failure
	}

	roleBlocks := make([]string, len(role))
	for i, block := range role {
		if roleBlocks[i] = block; !strings.Contains(block, "/") {
			roleBlocks[i] = block + "/32"
		}
	}

	within := prefixes(roleBlocks)

	for _, block := range prefixes(blocks) {
		reason := "%!w(<nil>)"
		found := false

		for _, outer := range within {
			subset, err := subsetOf(outer, block)
			if err != nil {
				reason, found = err.Error(), false

				break
			}

			if subset {
				found = true

				break
			}
		}

		if !found {
			return nil, internalError("failed to verify subset relationship between CIDR blocks on the role %q and "+
				"CIDR blocks on the secret ID %q: %s", roleBlocks, blocks, reason)
		}
	}

	return blocks, nil
}

// subsetOf is OpenBao's cidrutil.Subset: whether block lies within outer,
// refusing a zero prefix length on any address but the zero one.
func subsetOf(outer, block netip.Prefix) (bool, error) {
	switch {
	case outer.Bits() == 0 && !outer.Addr().IsUnspecified():
		return false, errors.New("CIDR to be checked against is not in its canonical form")
	case block.Bits() == 0 && !block.Addr().IsUnspecified():
		return false, errors.New("CIDR that needs to be checked is not in its canonical form")
	case block.Bits() < outer.Bits():
		return false, nil
	default:
		return outer.Contains(block.Masked().Addr()), nil
	}
}
