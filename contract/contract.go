// Package contract is the behavior an OpenBao 2.7.3 server shows its
// clients, as a test suite: run it against baomem and against a real
// `bao server -dev`, and both must pass. Every case works in a namespace of
// its own, so cases run in parallel against one server.
package contract

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Target is the OpenBao under test.
type Target struct {
	// Address is the server's origin, such as http://127.0.0.1:8200.
	Address string
	// RootToken holds the root policy in the root namespace.
	RootToken string
	// Advance moves the server's clock forward by at least d: baomem's
	// clock, or a real server's by waiting.
	Advance func(d time.Duration)
}

type testCase struct {
	name string
	run  func(t *testing.T, e *env)
}

func cases() []testCase {
	var all []testCase
	for _, group := range [][]testCase{
		systemCases(), namespaceCases(), policyCases(), tokenCases(), approleCases(), wrappingCases(),
		transitCases(), signingCases(), importCases(),
	} {
		all = append(all, group...)
	}

	return all
}

// Run runs every case as a parallel subtest; target answers the server each
// case uses, a fresh one or a shared one.
func Run(t *testing.T, target func(t testing.TB) Target) {
	t.Helper()

	for _, c := range cases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			c.run(t, newEnv(t, target(t)))
		})
	}
}

// env is one case's namespace on the target, with transit mounted at
// transit/ and AppRole at auth/approle/.
type env struct {
	target Target
	// root is the root token in the root namespace.
	root client
	// ns is the case's namespace path, without slashes.
	ns string
	// admin is the root token in the case's namespace.
	admin client
}

func newEnv(t *testing.T, target Target) *env {
	t.Helper()

	e := &env{target: target, ns: "c" + random(t)}
	e.root = client{t: t, address: target.Address, token: target.RootToken}
	e.root.call(http.MethodPost, "sys/namespaces/"+e.ns, nil).ok(t)
	e.admin = e.root.in(e.ns)
	e.admin.call(http.MethodPost, "sys/mounts/transit", map[string]any{"type": "transit"}).
		status(t, http.StatusNoContent)
	e.admin.call(http.MethodPost, "sys/auth/approle", map[string]any{"type": "approle"}).status(t, http.StatusNoContent)

	return e
}

func (e *env) advance(d time.Duration) { e.target.Advance(d) }

// policy writes an ACL policy in the case's namespace.
func (e *env) policy(name, rules string) {
	e.admin.call(http.MethodPut, "sys/policies/acl/"+name, map[string]any{"policy": rules}).
		status(e.admin.t, http.StatusNoContent)
}

// token creates a token in the case's namespace holding only policies.
func (e *env) token(policies ...string) client {
	reply := e.admin.call(http.MethodPost, "auth/token/create", map[string]any{
		"policies": policies, "no_default_policy": true, "ttl": "1h",
	}).ok(e.admin.t)

	return e.admin.as(reply.text(e.admin.t, "auth", "client_token"))
}

func random(t testing.TB) string {
	t.Helper()

	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}

	return hex.EncodeToString(b[:])
}

// client calls the target's HTTP API as one token in one namespace.
type client struct {
	t         testing.TB
	address   string
	token     string
	namespace string
}

func (c client) as(token string) client {
	c.token = token

	return c
}

func (c client) in(namespace string) client {
	c.namespace = namespace

	return c
}

// raw is a request body sent as is rather than encoded as JSON.
type raw string

// call makes one request; headers are name, value pairs.
func (c client) call(method, path string, body any, headers ...string) reply {
	c.t.Helper()

	var reader io.Reader = http.NoBody

	switch b := body.(type) {
	case nil:
	case raw:
		reader = strings.NewReader(string(b))
	default:
		payload, err := json.Marshal(b)
		if err != nil {
			c.t.Fatal(err)
		}

		reader = bytes.NewReader(payload)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, method, c.address+"/v1/"+path, reader)
	if err != nil {
		c.t.Fatal(err)
	}

	if c.token != "" {
		request.Header.Set("X-Vault-Token", c.token)
	}

	if c.namespace != "" {
		request.Header.Set("X-Vault-Namespace", c.namespace)
	}

	for i := 0; i+1 < len(headers); i += 2 {
		request.Header.Set(headers[i], headers[i+1])
	}

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		c.t.Fatal(err)
	}

	payload, err := io.ReadAll(response.Body)
	if closeErr := response.Body.Close(); err != nil || closeErr != nil {
		c.t.Fatal(err, closeErr)
	}

	r := reply{method: method, path: path, code: response.StatusCode, header: response.Header, raw: payload}
	if len(payload) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.UseNumber()

		if err := decoder.Decode(&r.body); err != nil {
			c.t.Fatalf("%s %s answered %d with a body that is not JSON: %q", method, path, r.code, payload)
		}
	}

	return r
}

type reply struct {
	method, path string
	code         int
	header       http.Header
	raw          []byte
	body         map[string]any
}

func (r reply) String() string { return fmt.Sprintf("%s %s: %d %s", r.method, r.path, r.code, r.raw) }

// status fails the test unless the reply has status code.
func (r reply) status(t testing.TB, code int) reply {
	t.Helper()

	if r.code != code {
		t.Fatalf("want %d, got %s", code, r)
	}

	return r
}

// ok fails the test unless the reply is a 200.
func (r reply) ok(t testing.TB) reply {
	t.Helper()

	return r.status(t, http.StatusOK)
}

// fails checks an error reply: its status and its exact error messages.
func (r reply) fails(t testing.TB, code int, messages ...string) {
	t.Helper()

	r.status(t, code)

	got, ok := r.body["errors"].([]any)
	if !ok {
		t.Fatalf("no errors array in %s", r)
	}

	want := make([]any, len(messages))
	for i, m := range messages {
		want[i] = m
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("want errors %q, got %s", messages, r)
	}
}

// multi formats one error message as OpenBao answers a backend failure.
func multi(message string) string { return "1 error occurred:\n\t* " + message + "\n\n" }

// denied checks the refusal of a token without the capability.
func (r reply) denied(t testing.TB) {
	t.Helper()
	r.fails(t, http.StatusForbidden, "1 error occurred:\n\t* permission denied\n\n")
}

// unauthenticated checks the refusal of a missing, unknown or expired token.
func (r reply) unauthenticated(t testing.TB) {
	t.Helper()
	r.fails(t, http.StatusForbidden, "permission denied")
}

func (r reply) value(t testing.TB, path ...string) any {
	t.Helper()

	var current any = r.body

	for _, key := range path {
		object, ok := current.(map[string]any)
		if !ok {
			t.Fatalf("no %v in %s", path, r)
		}

		if current, ok = object[key]; !ok {
			t.Fatalf("no %v in %s", path, r)
		}
	}

	return current
}

func (r reply) has(path ...string) bool {
	var current any = r.body

	for _, key := range path {
		object, ok := current.(map[string]any)
		if !ok {
			return false
		}

		if current, ok = object[key]; !ok {
			return false
		}
	}

	return true
}

func (r reply) text(t testing.TB, path ...string) string {
	t.Helper()

	s, ok := r.value(t, path...).(string)
	if !ok {
		t.Fatalf("%v is not a string in %s", path, r)
	}

	return s
}

func (r reply) number(t testing.TB, path ...string) int64 {
	t.Helper()

	n, ok := r.value(t, path...).(json.Number)
	if !ok {
		t.Fatalf("%v is not a number in %s", path, r)
	}

	i, err := n.Int64()
	if err != nil {
		t.Fatalf("%v is not an integer in %s", path, r)
	}

	return i
}

func (r reply) texts(t testing.TB, path ...string) []string {
	t.Helper()

	list, ok := r.value(t, path...).([]any)
	if !ok {
		t.Fatalf("%v is not a list in %s", path, r)
	}

	out := make([]string, len(list))
	for i, v := range list {
		if out[i], ok = v.(string); !ok {
			t.Fatalf("%v holds a non-string in %s", path, r)
		}
	}

	return out
}

// equal fails the test unless the value at path is want, compared as JSON.
func (r reply) equal(t testing.TB, want any, path ...string) {
	t.Helper()

	got := r.value(t, path...)

	wantJSON, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}

	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(wantJSON, gotJSON) {
		t.Fatalf("%v: want %s, got %s in %s", path, wantJSON, gotJSON, r)
	}
}

// as is v as a T, failing the test when it is not one.
func as[T any](t testing.TB, v any) T {
	t.Helper()

	typed, ok := v.(T)
	if !ok {
		t.Fatalf("%v is a %T, not a %T", v, v, typed)
	}

	return typed
}
