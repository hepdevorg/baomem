package baomem

import (
	_ "embed"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
)

//go:embed defaultpolicy.hcl
var defaultPolicyFile string

// defaultPolicyRules is OpenBao's default policy, which every namespace
// starts with: defaultpolicy.hcl (MPL-2.0, from OpenBao) after its header.
var defaultPolicyRules = defaultPolicyFile[strings.Index(defaultPolicyFile, "\n\n")+2:]

// Secrets engines and auth methods OpenBao ships that baomem does not
// implement: enabling one is refused as not implemented rather than as an
// unknown plugin.
var (
	unimplementedEngines = []string{"kv", "kv-v2", "pki", "ssh", "totp", "database", "kubernetes", "rabbitmq"}
	unimplementedMethods = []string{"userpass", "jwt", "oidc", "kubernetes", "cert"}
	unmountable          = []string{"cubbyhole", "identity", "system"}
	reservedMounts       = []string{"sys/", "auth/", "cubbyhole/", "identity/"}
)

func (c *core) sysRoute(r *request) *route {
	if rt := sysGap(r); rt != nil {
		return rt
	}

	switch {
	case r.rest == "health":
		return &route{unauthenticated: true, handle: c.health}
	case r.rest == "seal-status":
		return &route{unauthenticated: true, handle: c.sealStatus}
	case r.rest == "mounts" || r.rest == "auth":
		return &route{handle: c.listMounts}
	case strings.HasPrefix(r.rest, "mounts/"):
		return &route{handle: c.mountSecrets}
	case strings.HasPrefix(r.rest, "auth/"):
		return &route{sudo: true, handle: c.mountAuth}
	case r.rest == "audit":
		return &route{sudo: true, handle: func(r *request) (*reply, *apiError) {
			if r.op != opRead {
				return nil, errUnsupportedOperation
			}

			return &reply{data: map[string]any{}}, nil
		}}
	case r.rest == "policies/acl" || r.rest == "policies/acl/":
		return &route{handle: c.listPolicies}
	case strings.HasPrefix(r.rest, "policies/acl/"):
		return &route{handle: c.policy}
	case r.rest == "namespaces" || r.rest == "namespaces/":
		return &route{handle: c.listNamespaces}
	case strings.HasPrefix(r.rest, "namespaces/"):
		return &route{handle: c.namespace}
	case strings.HasPrefix(r.rest, "wrapping/"):
		if rt := c.wrappingRoute(r); rt != nil {
			return rt
		}
	}

	return &route{handle: func(*request) (*reply, *apiError) { return nil, errUnsupportedPath }}
}

func (c *core) health(r *request) (*reply, *apiError) {
	if r.ns != c.root {
		return nil, errInNamespace
	}

	if r.op != opRead {
		return nil, errUnsupportedOperation
	}

	return &reply{raw: map[string]any{
		"initialized": true, "sealed": false, "standby": false, "replication_performance_mode": "disabled",
		"replication_dr_mode": "disabled", "server_time_utc": r.now.Unix(), "version": version,
		"cluster_name": c.clusterName, "cluster_id": c.clusterID,
	}}, nil
}

func (c *core) sealStatus(r *request) (*reply, *apiError) {
	if r.op != opRead {
		return nil, errUnsupportedOperation
	}

	return &reply{raw: map[string]any{
		"type": "shamir", "initialized": true, "sealed": false, "t": 1, "n": 1, "progress": 0, "nonce": "",
		"recovery_seal": false, "version": version, "commit_date": "2026-11-19T20:06:41Z", "migration": false,
		"cluster_name": c.clusterName, "cluster_id": c.clusterID, "storage_type": "inmem",
	}}, nil
}

func mountEntry(kind, accessor, uuid, description string, local, builtin bool, config map[string]any) map[string]any {
	entry := map[string]any{
		"accessor": accessor, "config": config, "description": description, "external_entropy_access": false,
		"local": local, "options": nil, "plugin_version": "", "running_plugin_version": "v" + version + "+builtin.bao",
		"running_sha256": "", "seal_wrap": false, "type": kind, "uuid": uuid,
	}

	if !builtin {
		entry["options"] = map[string]any{}
		entry["deprecation_status"] = "supported"
	}

	return entry
}

func mountConfig(tokenType string) map[string]any {
	config := map[string]any{"default_lease_ttl": 0, "force_no_cache": false, "max_lease_ttl": 0}
	if tokenType != "" {
		config["token_type"] = tokenType
	}

	return config
}

func (c *core) listMounts(r *request) (*reply, *apiError) {
	if r.op != opRead {
		return nil, errUnsupportedOperation
	}

	prefix := ""
	if r.ns != c.root {
		prefix = "ns_"
	}

	data := map[string]any{}

	if r.rest == "mounts" {
		for path, kind := range map[string]string{"sys/": "system", "cubbyhole/": "cubbyhole", "identity/": "identity"} {
			data[path] = mountEntry(prefix+kind, r.ns.builtin[path], r.ns.uuid, "", path == "cubbyhole/", true,
				mountConfig(""))
		}

		for path, m := range r.ns.routes().secrets {
			data[path] = mountEntry(m.kind, m.accessor, m.uuid, m.description, false, false, mountConfig(""))
		}
	} else {
		tokenType := "default-service"
		if r.ns != c.root {
			tokenType = "default"
		}

		data["token/"] = mountEntry(prefix+"token", r.ns.builtin["token/"], r.ns.uuid, "token based credentials",
			false, true, mountConfig(tokenType))

		for path, m := range r.ns.routes().auths {
			data[path] = mountEntry(m.kind, m.accessor, m.uuid, m.description, false, false,
				mountConfig("default-service"))
		}
	}

	return &reply{data: data, top: data}, nil
}

func mountPath(path string) string { return strings.Trim(path, "/") + "/" }

func (c *core) mountSecrets(r *request) (*reply, *apiError) {
	path := mountPath(strings.TrimPrefix(r.rest, "mounts/"))

	switch r.op {
	case opDelete:
		return &reply{}, r.ns.change(func(t *routeTable) *apiError {
			delete(t.secrets, path)

			return nil
		})
	case opUpdate, opCreate:
	default:
		return nil, errUnsupportedOperation
	}

	kind, failure := r.data.text("type")
	if failure != nil {
		return nil, failure
	}

	for _, reserved := range reservedMounts {
		if strings.HasPrefix(path, reserved) || strings.HasPrefix(reserved, path) {
			return nil, userError("path is already in use at %s", path)
		}
	}

	switch {
	case kind == "transit":
	case slices.Contains(unmountable, kind):
		return nil, userError("mount type of %q is not mountable", kind)
	case slices.Contains(unimplementedEngines, kind):
		return nil, notImplemented("the " + kind + " secrets engine")
	default:
		return nil, userError("plugin not found in the catalog: %s", kind)
	}

	description, failure := r.data.text("description")
	if failure != nil {
		return nil, failure
	}

	m := &mount{
		path: path, kind: kind, accessor: kind + "_" + randomHex(8), uuid: randomUUID(), description: description,
		transit: newTransit(),
	}

	return &reply{}, r.ns.change(func(t *routeTable) *apiError {
		if existing, ok := overlaps(t.secrets, path); ok {
			return userError("path is already in use at %s", existing)
		}

		if conflict, ok := childConflict(r.ns, t, path); ok {
			return userError("path in use at %s", conflict)
		}

		t.secrets[path] = m

		return nil
	})
}

func (c *core) mountAuth(r *request) (*reply, *apiError) {
	path := mountPath(strings.TrimPrefix(r.rest, "auth/"))

	switch r.op {
	case opDelete:
		var removed *mount

		failure := r.ns.change(func(t *routeTable) *apiError {
			removed = t.auths[path]
			delete(t.auths, path)

			return nil
		})
		if removed != nil {
			c.revokeLogins(r.ns, "auth/"+path)
		}

		return &reply{}, failure
	case opUpdate, opCreate:
	default:
		return nil, errUnsupportedOperation
	}

	kind, failure := r.data.text("type")
	if failure != nil {
		return nil, failure
	}

	switch {
	case path == "token/" || strings.HasPrefix(path, "token/"):
		return nil, userError("path is already in use at %s", path)
	case kind == "approle":
	case slices.Contains(unimplementedMethods, kind):
		return nil, notImplemented("the " + kind + " auth method")
	default:
		return nil, userError("plugin not found in the catalog: %s", kind)
	}

	description, failure := r.data.text("description")
	if failure != nil {
		return nil, failure
	}

	m := &mount{
		path: path, kind: kind, accessor: "auth_" + kind + "_" + randomHex(8), uuid: randomUUID(),
		description: description, approle: newApprole(),
	}

	return &reply{}, r.ns.change(func(t *routeTable) *apiError {
		if existing, ok := overlaps(t.auths, path); ok {
			return userError("path is already in use at %s", existing)
		}

		t.auths[path] = m

		return nil
	})
}

func (c *core) listPolicies(r *request) (*reply, *apiError) {
	if r.op != opList {
		return nil, errUnsupportedOperation
	}

	keys := make([]string, 0, r.ns.policies.Size()+1)

	r.ns.policies.Range(func(name string, _ *policy) bool {
		keys = append(keys, name)

		return true
	})

	if r.ns == c.root {
		keys = append(keys, "root")
	}

	slices.Sort(keys)

	return &reply{data: map[string]any{"keys": keys}}, nil
}

func (c *core) policy(r *request) (*reply, *apiError) {
	name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(r.rest, "policies/acl/")))

	switch r.op {
	case opRead:
		if name == "root" {
			return &reply{data: policyData("root", "", time.Time{})}, nil
		}

		p, ok := r.ns.policies.Load(name)
		if !ok {
			return nil, errNotFound
		}

		return &reply{data: policyData(p.name, p.raw, p.modified)}, nil
	case opUpdate, opCreate:
		if name == "root" {
			return nil, userError(`cannot update "root" policy`)
		}

		rules, failure := r.data.text("policy")
		if failure != nil {
			return nil, failure
		}

		if rules == "" {
			return nil, userError("'policy' parameter not supplied or empty")
		}

		p, err := parsePolicy(name, r.ns.path, rules, r.now)
		if err != nil {
			return nil, userError("%s", err.Error())
		}

		r.ns.policies.Store(name, p)

		return &reply{}, nil
	case opDelete:
		switch name {
		case "root":
			return nil, userError(`cannot delete "root" policy`)
		case "default":
			return nil, userError("cannot delete default policy")
		}

		r.ns.policies.Delete(name)

		return &reply{}, nil
	default:
		return nil, errUnsupportedOperation
	}
}

func policyData(name, rules string, modified time.Time) map[string]any {
	data := map[string]any{
		"allow_slashes_in_identity_templates": false, "allow_wildcards_in_identity_templates": false,
		"cas_required": false, "name": name, "policy": rules,
	}

	if modified.IsZero() {
		data["version"] = 0
	} else {
		data["modified"] = timeText(modified)
	}

	return data
}

func namespaceData(ns *namespace) map[string]any {
	metadata := map[string]any{}
	for k, v := range ns.metadata {
		metadata[k] = v
	}

	return map[string]any{
		"custom_metadata": metadata, "id": ns.id, "locked": false, "path": ns.path, "tainted": false, "uuid": ns.uuid,
	}
}

// children answers the namespaces directly under parent.
func (c *core) children(parent *namespace) []*namespace {
	var out []*namespace

	c.namespaces.Range(func(path string, ns *namespace) bool {
		if rest, ok := strings.CutPrefix(path, parent.path); ok && rest != "" &&
			strings.Count(rest, "/") == 1 {
			out = append(out, ns)
		}

		return true
	})

	return out
}

func (c *core) listNamespaces(r *request) (*reply, *apiError) {
	if r.op != opList {
		return nil, errUnsupportedOperation
	}

	keys := []string{}
	info := map[string]any{}

	for _, ns := range c.children(r.ns) {
		key := strings.TrimPrefix(ns.path, r.ns.path)
		keys = append(keys, key)
		info[key] = namespaceData(ns)
	}

	if len(keys) == 0 {
		return nil, errNotFound
	}

	slices.Sort(keys)

	return &reply{data: map[string]any{"keys": keys, "key_info": info}}, nil
}

func (c *core) namespace(r *request) (*reply, *apiError) {
	path := r.ns.path + mountPath(strings.TrimPrefix(r.rest, "namespaces/"))

	switch r.op {
	case opRead:
		ns, ok := c.namespaces.Load(path)
		if !ok {
			return nil, errNotFound
		}

		return &reply{data: namespaceData(ns)}, nil
	case opUpdate, opCreate:
		return c.createNamespace(r, strings.TrimPrefix(r.rest, "namespaces/"))
	case opDelete:
		ns, ok := c.namespaces.Load(path)
		if !ok {
			return &reply{}, nil
		}

		if len(c.children(ns)) > 0 {
			return nil, userError("unable to delete namespace containing child namespaces")
		}

		c.namespaces.Delete(path)
		c.revokeLogins(ns, "")

		if failure := r.ns.change(func(t *routeTable) *apiError {
			delete(t.children, strings.TrimPrefix(path, r.ns.path))

			return nil
		}); failure != nil {
			return nil, failure
		}

		return &reply{status: http.StatusOK, data: map[string]any{"status": "in-progress"}}, nil
	default:
		return nil, errUnsupportedOperation
	}
}

// reservedNamespaces are names no namespace may take.
var reservedNamespaces = []string{"", ".", "..", "root", "sys", "audit", "auth", "cubbyhole", "identity"}

func validNamespaceName(name string) *apiError {
	clipped := strings.Trim(name, "/")

	switch {
	case clipped == "":
		return userError("namespace name cannot be empty")
	case strings.Contains(clipped, "/"):
		return userError("namespace name cannot contain /")
	case slices.Contains(reservedNamespaces, clipped):
		return userError("%q is a reserved path and cannot be used as a namespace name", clipped+"/")
	}

	for _, r := range clipped {
		switch {
		case !unicode.IsGraphic(r):
			return userError("%q contains unicode characters that cannot be used in a namespace name: %q", clipped, r)
		case unicode.IsSpace(r):
			return userError("%q contains space characters that cannot be used in a namespace name", clipped)
		case r == '+' || r == '*':
			return userError("%q contains wildcard characters that cannot be used in a namespace name: %q", clipped, r)
		}
	}

	return nil
}

// createNamespace creates child name of the request's namespace, or answers
// it when it exists. The name is claimed in the parent's route table, so it
// can never shadow a mount and no mount can later shadow it.
func (c *core) createNamespace(r *request, name string) (*reply, *apiError) {
	if failure := validNamespaceName(name); failure != nil {
		return nil, failure
	}

	child := strings.Trim(name, "/") + "/"
	path := r.ns.path + child

	if ns, ok := c.namespaces.Load(path); ok {
		return &reply{data: namespaceData(ns)}, nil
	}

	metadata, failure := r.data.metadata("custom_metadata")
	if failure != nil {
		return nil, failure
	}

	if failure := r.ns.change(func(t *routeTable) *apiError {
		for mounted := range t.secrets {
			if strings.HasPrefix(mounted, child) {
				return userError("failed to insert namespace entry: cannot mount namespace over existing mount %q",
					r.ns.path+mounted)
			}
		}

		t.children[child] = true

		return nil
	}); failure != nil {
		return nil, failure
	}

	ns, _ := c.namespaces.LoadOrCompute(path, func() (*namespace, bool) {
		return newNamespace(randomString(6), path, metadata, r.now), false
	})

	return &reply{data: namespaceData(ns)}, nil
}
