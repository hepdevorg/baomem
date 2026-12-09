---
name: baomem-testing
description: Testing Go code against OpenBao with baomem, the in-process double. Use when a Go test needs OpenBao (transit, AppRole, tokens, policies, namespaces, response wrapping), or a test against a baomem double fails in a way that points at the double.
---

# Testing with baomem

A double answers OpenBao 2.7.3's HTTP API from memory. Treat it as a fresh, empty `bao server -dev`
per test: configure it as an operator would, then hand the code under test only what production
hands it.

## Steps

1. Start one double per test with `baomem.New(t)`: it closes at cleanup, and its state and clock
   are the test's alone. Done when no double outlives or is shared beyond its test.
2. Configure it through the API with `bao.RootToken`: enable mounts (`sys/mounts/transit`,
   `sys/auth/approle`), write policies, roles and keys. The real policies of the code under test
   are the ones to load, so the test proves them too.
3. Give the code under test production's inputs: `bao.URL` as its address, and for AppRole a role
   ID plus a response-wrapped secret ID, never the root token. Done when the root token appears only
   in setup.
4. Expire tokens, secret IDs and wrapping tokens with `bao.Advance(d)`, never by waiting.
5. A `501` with `baomem: <path> is not implemented` is a gap of the double, not of your code: check
   the capabilities table in the README, then either add the capability (`baomem-contract` skill)
   or keep that test in the tier that runs real OpenBao.

## Example

A helper for raw API calls, and an operator setup followed by a service login and a transit call:

```go
// call makes one OpenBao API call with token and answers the status and the
// decoded body; headers are name, value pairs.
func call(
	t *testing.T,
	bao *baomem.Server,
	token, method, path string,
	body any,
	headers ...string,
) (int, map[string]any) {
	t.Helper()

	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}

	request, err := http.NewRequestWithContext(t.Context(), method, bao.URL+"/v1/"+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}

	request.Header.Set("X-Vault-Token", token)

	for i := 0; i+1 < len(headers); i += 2 {
		request.Header.Set(headers[i], headers[i+1])
	}

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}

	answer := map[string]any{}
	if err := json.NewDecoder(response.Body).
		Decode(&answer); err != nil &&
		response.StatusCode != http.StatusNoContent {
		t.Fatal(err)
	}

	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}

	return response.StatusCode, answer
}
```

```go
// TestOperatorSetup configures a double as an operator configures OpenBao,
// then logs in as the service would.
func TestOperatorSetup(t *testing.T) {
	bao := baomem.New(t)
	root := bao.RootToken

	call(t, bao, root, http.MethodPost, "sys/mounts/transit", map[string]any{"type": "transit"})
	call(t, bao, root, http.MethodPost, "sys/auth/approle", map[string]any{"type": "approle"})
	call(
		t,
		bao,
		root,
		http.MethodPost,
		"transit/keys/evidence",
		map[string]any{"type": "aes256-gcm96", "derived": true},
	)
	call(t, bao, root, http.MethodPut, "sys/policies/acl/api", map[string]any{
		"policy": `path "transit/datakey/wrapped/evidence" { capabilities = ["update"] }`,
	})
	call(t, bao, root, http.MethodPost, "auth/approle/role/api", map[string]any{
		"token_policies": "api", "token_no_default_policy": true, "token_period": "1h",
	})

	_, roleID := call(t, bao, root, http.MethodGet, "auth/approle/role/api/role-id", nil)
	_, wrapped := call(t, bao, root, http.MethodPost, "auth/approle/role/api/secret-id", nil, "X-Vault-Wrap-TTL", "60s")
	_, unwrapped := call(t, bao, field(t, wrapped, "wrap_info", "token"), http.MethodPost, "sys/wrapping/unwrap", nil)
	_, login := call(t, bao, "", http.MethodPost, "auth/approle/login", map[string]any{
		"role_id": field(t, roleID, "data", "role_id"), "secret_id": field(t, unwrapped, "data", "secret_id"),
	})

	service := field(t, login, "auth", "client_token")
	context := base64.StdEncoding.EncodeToString([]byte("workspace-1"))

	status, key := call(t, bao, service, http.MethodPost, "transit/datakey/wrapped/evidence",
		map[string]any{"bits": 256, "context": context})
	if status != http.StatusOK || !strings.HasPrefix(field(t, key, "data", "ciphertext"), "vault:v1:") {
		t.Fatalf("datakey: %d %v", status, key)
	}

	if status, _ := call(t, bao, service, http.MethodPost, "transit/decrypt/evidence", map[string]any{
		"ciphertext": field(t, key, "data", "ciphertext"), "context": context,
	}); status != http.StatusForbidden {
		t.Fatalf("the api policy allowed decrypt: %d", status)
	}
}
```

Moving the clock:

```go
// TestExpiry moves the double's clock instead of waiting.
func TestExpiry(t *testing.T) {
	bao := baomem.New(t)

	_, created := call(t, bao, bao.RootToken, http.MethodPost, "auth/token/create",
		map[string]any{"policies": []string{"default"}, "ttl": "1h"})
	token := field(t, created, "auth", "client_token")

	bao.Advance(2 * time.Hour)

	if status, _ := call(t, bao, token, http.MethodGet, "auth/token/lookup-self", nil); status != http.StatusForbidden {
		t.Fatalf("an expired token answered %d", status)
	}
}
```

## Gotchas

- The double serves plain HTTP on 127.0.0.1: a client that insists on https needs its loopback
  exception enabled.
- Ciphertexts, signatures and tokens from one double mean nothing to another or to OpenBao.
- Closing a double leaves `http.DefaultTransport` alone, so parallel tests may share
  `http.DefaultClient`.
