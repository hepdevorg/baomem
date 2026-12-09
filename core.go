package baomem

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/puzpuzpuz/xsync/v4"
)

// version is the OpenBao release baomem answers as.
const version = "2.7.3"

const maxRequestSize = 32 << 20

// systemMaxTTL is the dev server's default and maximum lease TTL.
const systemMaxTTL = 768 * time.Hour

type core struct {
	// offset is how far Advance moved the clock, in nanoseconds.
	offset atomic.Int64

	root       *namespace
	namespaces *xsync.Map[string, *namespace]
	tokens     *xsync.Map[string, *token]
	accessors  *xsync.Map[string, string]
	wraps      *xsync.Map[string, *wrapped]

	clusterName string
	clusterID   string
}

func newCore(rootToken string) *core {
	c := &core{
		namespaces:  xsync.NewMap[string, *namespace](),
		tokens:      xsync.NewMap[string, *token](),
		accessors:   xsync.NewMap[string, string](),
		wraps:       xsync.NewMap[string, *wrapped](),
		clusterName: "vault-cluster-" + randomHex(8),
		clusterID:   randomUUID(),
	}

	now := c.now()
	c.root = newNamespace("root", "", nil, now)
	c.namespaces.Store("", c.root)

	root := &token{
		id: rootToken, accessor: randomString(24), ns: c.root, policies: []string{"root"}, path: "auth/token/root",
		displayName: "root", issued: now, renewable: false, orphan: true,
	}
	c.store(root)

	return c
}

func (c *core) now() time.Time { return time.Now().Add(time.Duration(c.offset.Load())) }

// namespace is one OpenBao namespace: its own mounts, policies and tokens.
type namespace struct {
	id       string
	uuid     string
	path     string
	metadata map[string]string
	secrets  *xsync.Map[string, *mount]
	auths    *xsync.Map[string, *mount]
	policies *xsync.Map[string, *policy]
	// builtin holds the accessors of the mounts every namespace has.
	builtin map[string]string
}

func newNamespace(id, path string, metadata map[string]string, now time.Time) *namespace {
	ns := &namespace{
		id: id, uuid: randomUUID(), path: path, metadata: metadata,
		secrets:  xsync.NewMap[string, *mount](),
		auths:    xsync.NewMap[string, *mount](),
		policies: xsync.NewMap[string, *policy](),
		builtin: map[string]string{
			"sys/": "system_" + randomHex(8), "cubbyhole/": "cubbyhole_" + randomHex(8),
			"identity/": "identity_" + randomHex(8), "token/": "auth_token_" + randomHex(8),
		},
	}

	defaultPolicy, err := parsePolicy("default", path, defaultPolicyRules, now)
	if err != nil {
		panic("baomem: the default policy does not parse: " + err.Error())
	}

	ns.policies.Store("default", defaultPolicy)

	return ns
}

// suffix is what tokens and accessors of the namespace end with.
func (ns *namespace) suffix() string {
	if ns.path == "" {
		return ""
	}

	return "." + ns.id
}

type operation int

const (
	opRead operation = iota
	opList
	opUpdate
	opCreate
	opDelete
)

func (o operation) capability() uint32 {
	switch o {
	case opRead:
		return capRead
	case opList:
		return capList
	case opCreate:
		return capCreate
	case opDelete:
		return capDelete
	default:
		return capUpdate
	}
}

// mount is a secrets engine or auth method enabled in a namespace.
type mount struct {
	path        string
	kind        string
	accessor    string
	uuid        string
	description string
	transit     *transitEngine
	approle     *approleEngine
}

type request struct {
	c       *core
	ns      *namespace
	path    string
	op      operation
	data    fields
	header  http.Header
	wrapTTL time.Duration
	remote  netip.Addr
	now     time.Time
	// token is the calling token; nil on unauthenticated paths.
	token *token
	// mountPath is the matched mount's path, such as "transit/" or
	// "auth/approle/", and rest the request path after it.
	mountPath string
	rest      string
}

type route struct {
	handle func(r *request) (*reply, *apiError)
	// exists, when set, tells create from update: a write to a path that
	// does not exist yet needs the create capability.
	exists          func(r *request) bool
	unauthenticated bool
	sudo            bool
}

// reply is a successful answer.
type reply struct {
	status   int
	data     map[string]any
	auth     map[string]any
	warnings []string
	wrapInfo map[string]any
	// raw replaces the response envelope (sys/health, sys/seal-status).
	raw map[string]any
	// top adds keys beside the envelope's (sys/mounts lists its mounts at
	// the top level too).
	top map[string]any
}

func (r *reply) empty() bool {
	return r.raw == nil && r.data == nil && r.auth == nil && r.wrapInfo == nil && len(r.warnings) == 0
}

func (c *core) ServeHTTP(w http.ResponseWriter, hr *http.Request) {
	result, failure := c.dispatch(hr)

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")

	if failure != nil {
		writeJSON(w, failure.status, map[string]any{"errors": failure.messages}, hr.Method)

		return
	}

	switch {
	case result.raw != nil:
		writeJSON(w, http.StatusOK, result.raw, hr.Method)
	case result.empty() && result.status == 0:
		w.WriteHeader(http.StatusNoContent)
	default:
		status := result.status
		if status == 0 {
			status = http.StatusOK
		}

		requestID := randomUUID()
		if result.wrapInfo != nil {
			requestID = ""
		}

		body := map[string]any{
			"request_id": requestID, "lease_id": "", "renewable": false, "lease_duration": 0,
			"data": nilMap(result.data), "wrap_info": nilMap(result.wrapInfo), "warnings": nilList(result.warnings),
			"auth": nilMap(result.auth),
		}
		for k, v := range result.top {
			body[k] = v
		}

		writeJSON(w, status, body, hr.Method)
	}
}

func nilMap(m map[string]any) any {
	if m == nil {
		return nil
	}

	return m
}

func nilList(l []string) any {
	if l == nil {
		return nil
	}

	return l
}

func writeJSON(w http.ResponseWriter, status int, body any, method string) {
	payload, err := json.Marshal(body)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)

		return
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(status)

	if method == http.MethodHead {
		return
	}

	if _, err := w.Write(payload); err != nil {
		return
	}
}

func (c *core) dispatch(hr *http.Request) (*reply, *apiError) {
	path, ok := strings.CutPrefix(hr.URL.Path, "/v1/")
	if !ok {
		return nil, errNotFound
	}

	ns, path, failure := c.resolve(hr.Header.Get("X-Vault-Namespace"), strings.TrimLeft(path, "/"))
	if failure != nil {
		return nil, failure
	}

	r := &request{c: c, ns: ns, path: path, header: hr.Header, now: c.now()}
	if addrPort, err := netip.ParseAddrPort(hr.RemoteAddr); err == nil {
		r.remote = addrPort.Addr().Unmap()
	}

	if r.op, failure = operationOf(hr); failure != nil {
		return nil, failure
	}

	if r.data, failure = body(hr); failure != nil {
		return nil, failure
	}

	if r.wrapTTL, failure = wrapHeader(hr.Header.Get("X-Vault-Wrap-TTL")); failure != nil {
		return nil, failure
	}

	rt := c.route(r)
	tokenID := requestToken(hr)

	if r.path == "sys/wrapping/unwrap" && !r.data.has("token") {
		return c.unwrap(r, tokenID)
	}

	var pending *token

	if rt == nil || !rt.unauthenticated {
		var allowed bool
		if pending, allowed, failure = c.authorize(r, rt, tokenID); failure != nil {
			return nil, failure
		}

		if !allowed {
			c.finishUse(pending)

			return nil, errDenied
		}
	}

	defer c.finishUse(pending)

	if rt == nil {
		return nil, noHandler(r.path)
	}

	result, failure := rt.handle(r)
	if failure != nil {
		return nil, failure
	}

	if r.wrapTTL > 0 && !result.empty() && result.raw == nil && result.status == 0 {
		return c.wrap(r, result), nil
	}

	return result, nil
}

func operationOf(hr *http.Request) (operation, *apiError) {
	switch hr.Method {
	case http.MethodGet, http.MethodHead:
		if list, err := strconv.ParseBool(hr.URL.Query().Get("list")); err == nil && list {
			return opList, nil
		}

		return opRead, nil
	case "LIST":
		return opList, nil
	case http.MethodPost, http.MethodPut:
		return opUpdate, nil
	case http.MethodDelete:
		return opDelete, nil
	default:
		return 0, &apiError{status: http.StatusMethodNotAllowed, messages: []string{}}
	}
}

func body(hr *http.Request) (fields, *apiError) {
	data := fields{}

	if hr.Method == http.MethodGet || hr.Method == http.MethodHead {
		for k, v := range hr.URL.Query() {
			if k != "list" && k != "help" && len(v) > 0 {
				data[k] = v[0]
			}
		}

		return data, nil
	}

	payload, err := io.ReadAll(io.LimitReader(hr.Body, maxRequestSize+1))
	if err != nil {
		return nil, userError("failed to read request body: %v", err)
	}

	if len(payload) > maxRequestSize {
		return nil, &apiError{
			status:   http.StatusRequestEntityTooLarge,
			messages: []string{"http: request body too large"},
		}
	}

	if len(bytes.TrimSpace(payload)) == 0 {
		return data, nil
	}

	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()

	if err := decoder.Decode(&data); err != nil {
		return nil, userError("failed to parse JSON input: %v", err)
	}

	return data, nil
}

func wrapHeader(value string) (time.Duration, *apiError) {
	if value == "" {
		return 0, nil
	}

	ttl, err := parseDuration(value)
	if err != nil {
		return 0, userError("error parsing %s header: %v", "X-Vault-Wrap-TTL", err)
	}

	return max(ttl, 0), nil
}

func requestToken(hr *http.Request) string {
	if token := hr.Header.Get("X-Vault-Token"); token != "" {
		return token
	}

	bearer, _ := strings.CutPrefix(hr.Header.Get("Authorization"), "Bearer ")

	return strings.TrimSpace(bearer)
}

// resolve finds the request's namespace from the header, then from leading
// path segments that name child namespaces.
func (c *core) resolve(header, path string) (*namespace, string, *apiError) {
	ns := c.root

	if base := strings.Trim(header, "/"); base != "" {
		found, ok := c.namespaces.Load(base + "/")
		if !ok {
			return nil, "", errNoNamespace
		}

		ns = found
	}

	for {
		segment, rest, found := strings.Cut(path, "/")
		if !found {
			return ns, path, nil
		}

		child, ok := c.namespaces.Load(ns.path + segment + "/")
		if !ok {
			return ns, path, nil
		}

		ns, path = child, rest
	}
}

// authorize checks the request's token and its ACL. It answers the token
// whose use the request spent, to be finished after the request.
func (c *core) authorize(r *request, rt *route, tokenID string) (*token, bool, *apiError) {
	if w, ok := c.wraps.LoadAndDelete(tokenID); ok && w.live(r.now) {
		return nil, wrappingACL.allows(check{path: r.path, op: r.op, data: r.data, ns: r.ns}), nil
	}

	t := c.live(tokenID, r.now, r.remote)
	if t == nil {
		return nil, false, errNoToken
	}

	if rt != nil && rt.exists != nil && r.op == opUpdate && !rt.exists(r) {
		r.op = opCreate
	}

	allowed := c.aclOf(t).allows(check{
		path: r.ns.path + r.path, op: r.op, data: r.data, wrapTTL: r.wrapTTL, sudo: rt != nil && rt.sudo, ns: r.ns,
	})

	used := c.use(t)
	if used == nil {
		return nil, false, errNoToken
	}

	r.token = used

	return used, allowed, nil
}

func (c *core) aclOf(t *token) *acl {
	if t.isRoot() {
		return &acl{root: t.ns}
	}

	policies := make([]*policy, 0, len(t.policies))

	for _, name := range t.policies {
		if p, ok := t.ns.policies.Load(name); ok {
			policies = append(policies, p)
		}
	}

	return newACL(policies)
}

// route finds what serves the request's path; nil when no mount does.
func (c *core) route(r *request) *route {
	switch {
	case r.path == "sys" || strings.HasPrefix(r.path, "sys/"):
		r.mountPath, r.rest = "sys/", strings.TrimPrefix(strings.TrimPrefix(r.path, "sys"), "/")

		return c.sysRoute(r)
	case slices.Contains([]string{"cubbyhole", "identity"}, firstSegment(r.path)):
		return unimplementedRoute(r.path, false)
	case r.path == "auth/token" || strings.HasPrefix(r.path, "auth/token/"):
		r.mountPath, r.rest = "auth/token/", strings.TrimPrefix(strings.TrimPrefix(r.path, "auth/token"), "/")

		return c.tokenRoute(r)
	case strings.HasPrefix(r.path, "auth/"):
		m, rest, ok := longestMount(r.ns.auths, strings.TrimPrefix(r.path, "auth/"))
		if !ok {
			return nil
		}

		r.mountPath, r.rest = "auth/"+m.path, rest

		return m.approle.route(r)
	default:
		m, rest, ok := longestMount(r.ns.secrets, r.path)
		if !ok {
			return nil
		}

		r.mountPath, r.rest = m.path, rest

		return m.transit.route(r)
	}
}

func longestMount(mounts *xsync.Map[string, *mount], path string) (*mount, string, bool) {
	var best *mount

	mounts.Range(func(key string, m *mount) bool {
		if (strings.HasPrefix(path, key) || path+"/" == key) && (best == nil || len(key) > len(best.path)) {
			best = m
		}

		return true
	})

	if best == nil {
		return nil, "", false
	}

	rest := strings.TrimPrefix(path, best.path)
	if path+"/" == best.path {
		rest = ""
	}

	return best, rest, true
}
