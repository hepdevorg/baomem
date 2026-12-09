package baomem

import (
	"time"
)

// wrapped is a response held for a single-use response-wrapping token.
type wrapped struct {
	token        string
	accessor     string
	creationPath string
	created      time.Time
	ttl          time.Duration
	data         map[string]any
	auth         map[string]any
	warnings     []string
}

func (w *wrapped) live(now time.Time) bool { return now.Before(w.created.Add(w.ttl)) }

// responseWrappingRules is the policy of a response-wrapping token.
const responseWrappingRules = `
path "cubbyhole/response" {
    capabilities = ["create", "read"]
}

path "sys/wrapping/unwrap" {
    capabilities = ["update"]
}

path "auth/token/revoke-self" {
    capabilities = ["update"]
}
`

var wrappingACL = func() *acl {
	p, err := parsePolicy("response-wrapping", "", responseWrappingRules, time.Time{})
	if err != nil {
		panic("baomem: the response-wrapping policy does not parse: " + err.Error())
	}

	return newACL([]*policy{p}, time.Time{})
}()

var errNotWrapping = userError("wrapping token is not valid or does not exist")

// wrap holds result for a new wrapping token and answers the token.
func (c *core) wrap(r *request, result *reply) *reply {
	w := &wrapped{
		token: "s." + randomString(24) + r.ns.suffix(), accessor: randomString(24) + r.ns.suffix(),
		creationPath: r.path, created: r.now, ttl: r.wrapTTL,
		data: result.data, auth: result.auth, warnings: result.warnings,
	}
	c.wraps.Store(w.token, w)

	info := map[string]any{
		"token": w.token, "accessor": w.accessor, "ttl": seconds(w.ttl), "creation_time": timeText(w.created),
		"creation_path": w.creationPath,
	}

	switch {
	case result.auth != nil:
		info["wrapped_accessor"] = result.auth["accessor"]
	case result.data["secret_id_accessor"] != nil:
		info["wrapped_accessor"] = result.data["secret_id_accessor"]
	}

	return &reply{wrapInfo: info}
}

// unwrap spends wrapping token id and answers the response it held.
func (c *core) unwrap(r *request, id string) (*reply, *apiError) {
	w, ok := c.wraps.LoadAndDelete(id)
	if !ok || !w.live(r.now) {
		return nil, errNotWrapping
	}

	return &reply{data: w.data, auth: w.auth, warnings: w.warnings}, nil
}

func (c *core) wrappingRoute(r *request) *route {
	switch r.rest {
	case "wrapping/lookup":
		return &route{unauthenticated: true, handle: func(r *request) (*reply, *apiError) {
			if r.op != opUpdate {
				return nil, errUnsupportedOperation
			}

			id, failure := r.data.text("token")
			if failure != nil {
				return nil, failure
			}

			w, ok := c.wraps.Load(id)
			if !ok || !w.live(r.now) {
				return nil, errNotWrapping
			}

			return &reply{data: map[string]any{
				"creation_path": w.creationPath, "creation_time": timeText(w.created), "creation_ttl": seconds(w.ttl),
			}}, nil
		}}
	case "wrapping/unwrap":
		return &route{handle: func(r *request) (*reply, *apiError) {
			if r.op != opUpdate {
				return nil, errUnsupportedOperation
			}

			id, failure := r.data.text("token")
			if failure != nil {
				return nil, failure
			}

			return c.unwrap(r, id)
		}}
	case "wrapping/wrap":
		return &route{handle: func(r *request) (*reply, *apiError) {
			if r.op != opUpdate {
				return nil, errUnsupportedOperation
			}

			if r.wrapTTL == 0 {
				return nil, userError("endpoint requires response wrapping to be used")
			}

			return &reply{data: r.data}, nil
		}}
	default:
		return nil
	}
}
