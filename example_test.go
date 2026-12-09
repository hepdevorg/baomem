package baomem_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hepdevorg/baomem"
)

// The functions in this file are the code of README.md and skills/: each
// snippet there is copied from here (TestDocumentedCodeCompiles checks it), so
// it compiles, passes lint and runs.

func TestQuickStart(t *testing.T) {
	bao := baomem.New(t) // stopped when the test ends

	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, bao.URL+"/v1/sys/mounts/transit",
		strings.NewReader(`{"type":"transit"}`))
	if err != nil {
		t.Fatal(err)
	}

	request.Header.Set("X-Vault-Token", bao.RootToken)

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}

	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}

	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("enable transit: %d", response.StatusCode)
	}
}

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

func field(t *testing.T, answer map[string]any, path ...string) string {
	t.Helper()

	var current any = answer
	for _, key := range path {
		object, ok := current.(map[string]any)
		if !ok {
			t.Fatalf("no %v in %v", path, answer)
		}

		current = object[key]
	}

	text, ok := current.(string)
	if !ok {
		t.Fatalf("%v is not a string in %v", path, answer)
	}

	return text
}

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

// openBao answers the OpenBao a test runs against: the server the
// integration tier starts (OPENBAO_ADDR and OPENBAO_TOKEN), else a double
// of its own.
func openBao(t *testing.T) (address, rootToken string) {
	t.Helper()

	if address, ok := os.LookupEnv("OPENBAO_ADDR"); ok {
		return address, os.Getenv("OPENBAO_TOKEN")
	}

	bao := baomem.New(t)

	return bao.URL, bao.RootToken
}

func TestOpenBaoSelection(t *testing.T) {
	address, rootToken := openBao(t)

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address+"/v1/auth/token/lookup-self",
		http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	request.Header.Set("X-Vault-Token", rootToken)

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}

	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}

	if response.StatusCode != http.StatusOK {
		t.Fatalf("lookup-self as the root token: %d", response.StatusCode)
	}
}
