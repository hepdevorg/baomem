package baomem_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	"github.com/hepdevorg/baomem"
)

// Closing one double must leave other connections of the shared default
// transport alone: httptest's Close drops every idle connection of
// http.DefaultTransport, which broke requests parallel tests were making to
// their own doubles.
func TestCloseLeavesOtherConnectionsAlone(t *testing.T) {
	t.Parallel()

	kept := baomem.New(t)

	closed, err := baomem.Start()
	if err != nil {
		t.Fatal(err)
	}

	health := func() bool {
		reused := false
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
		})

		request, err := http.NewRequestWithContext(ctx, http.MethodGet, kept.URL+"/v1/sys/health", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}

		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := io.Copy(io.Discard, response.Body); err != nil {
			t.Fatal(err)
		}

		if err := response.Body.Close(); err != nil {
			t.Fatal(err)
		}

		return reused
	}

	health()

	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}

	if !health() {
		t.Fatal("closing one double closed another double's idle connection")
	}
}

// Every path README lists as not implemented answers 501, never an answer
// that looks like OpenBao's: a client must not mistake a gap for behavior.
func TestUnimplementedAnswers501(t *testing.T) {
	t.Parallel()

	bao := baomem.New(t)
	call := func(method, path, body string, token bool) int {
		request, err := http.NewRequestWithContext(t.Context(), method, bao.URL+"/v1/"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}

		if token {
			request.Header.Set("X-Vault-Token", bao.RootToken)
		}

		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}

		if err := response.Body.Close(); err != nil {
			t.Fatal(err)
		}

		return response.StatusCode
	}

	for _, mount := range []string{"sys/mounts/transit", "sys/auth/approle"} {
		kind := mount[strings.LastIndex(mount, "/")+1:]
		if status := call(http.MethodPost, mount, `{"type":"`+kind+`"}`, true); status != http.StatusNoContent {
			t.Fatalf("enable %s: %d", kind, status)
		}
	}

	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "sys/mounts/kv", `{"type":"kv"}`},
		{http.MethodPost, "sys/mounts/kv2", `{"type":"kv-v2"}`},
		{http.MethodPost, "sys/mounts/pki", `{"type":"pki"}`},
		{http.MethodPost, "sys/mounts/ssh", `{"type":"ssh"}`},
		{http.MethodPost, "sys/mounts/totp", `{"type":"totp"}`},
		{http.MethodPost, "sys/mounts/db", `{"type":"database"}`},
		{http.MethodPost, "sys/mounts/k8s", `{"type":"kubernetes"}`},
		{http.MethodPost, "sys/mounts/rabbit", `{"type":"rabbitmq"}`},
		{http.MethodPost, "sys/auth/userpass", `{"type":"userpass"}`},
		{http.MethodPost, "sys/auth/cert", `{"type":"cert"}`},
		{http.MethodPost, "sys/auth/jwt", `{"type":"jwt"}`},
		{http.MethodPost, "sys/auth/oidc", `{"type":"oidc"}`},
		{http.MethodPost, "sys/auth/k8s", `{"type":"kubernetes"}`},
		{http.MethodGet, "cubbyhole/x", ""},
		{http.MethodGet, "identity/entity/id/x", ""},
		{http.MethodGet, "sys/leader", ""},
		{http.MethodPost, "sys/init", "{}"},
		{http.MethodPost, "sys/seal", "{}"},
		{http.MethodPost, "sys/unseal", "{}"},
		{http.MethodPost, "sys/rekey/init", "{}"},
		{http.MethodPost, "sys/rotate", "{}"},
		{http.MethodPost, "sys/generate-root/attempt", "{}"},
		{http.MethodPost, "sys/step-down", "{}"},
		{http.MethodGet, "sys/ha-status", ""},
		{http.MethodGet, "sys/host-info", ""},
		{http.MethodGet, "sys/in-flight-req", ""},
		{http.MethodGet, "sys/key-status", ""},
		{http.MethodGet, "sys/version-history", ""},
		{http.MethodGet, "sys/metrics", ""},
		{http.MethodGet, "sys/pprof/heap", ""},
		{http.MethodGet, "sys/monitor", ""},
		{http.MethodGet, "sys/loggers", ""},
		{http.MethodGet, "sys/config/cors", ""},
		{http.MethodGet, "sys/config/ui/headers", ""},
		{http.MethodGet, "sys/quotas/config", ""},
		{http.MethodGet, "sys/locked-users", ""},
		{http.MethodGet, "sys/plugins/catalog", ""},
		{http.MethodGet, "sys/internal/specs/openapi", ""},
		{http.MethodPost, "sys/tools/hash", `{"input":"aGVwYQ=="}`},
		{http.MethodPost, "sys/tools/random", "{}"},
		{http.MethodGet, "sys/raw/core", ""},
		{http.MethodPost, "sys/remount", "{}"},
		{http.MethodPost, "sys/capabilities-self", `{"path":"x"}`},
		{http.MethodPost, "sys/decode-token", "{}"},
		{http.MethodPost, "sys/leases/lookup", "{}"},
		{http.MethodGet, "sys/workflows/manage", ""},
		{http.MethodGet, "sys/external-keys/configs", ""},
		{http.MethodPost, "sys/control-group/request", "{}"},
		{http.MethodPost, "sys/mfa/validate", "{}"},
		{http.MethodPost, "sys/audit/file", `{"type":"file"}`},
		{http.MethodPost, "sys/audit-hash/file", `{"input":"x"}`},
		{http.MethodPost, "sys/mounts/transit/tune", "{}"},
		{http.MethodPost, "sys/auth/approle/tune", "{}"},
		{http.MethodGet, "sys/policy", ""},
		{http.MethodGet, "sys/policies/password/p", ""},
		{http.MethodGet, "sys/policies/detailed/acl", ""},
		{http.MethodPost, "sys/namespaces/api-lock/lock", "{}"},
		{http.MethodPost, "sys/namespaces/team/seal", "{}"},
		{http.MethodPost, "sys/wrapping/rewrap", `{"token":"x"}`},
		{http.MethodPost, "auth/token/create/role", "{}"},
		{http.MethodGet, "auth/token/roles/role", ""},
		{"LIST", "auth/token/accessors", ""},
		{http.MethodPost, "auth/token/renew-accessor", "{}"},
		{http.MethodPost, "auth/token/revoke-orphan", "{}"},
		{http.MethodPost, "auth/token/tidy", "{}"},
		{http.MethodPost, "auth/approle/role/r/policies", "{}"},
		{http.MethodPost, "auth/approle/role/r/custom-secret-id", "{}"},
		{http.MethodPost, "auth/approle/tidy/secret-id", "{}"},
		{http.MethodPost, "transit/hmac/k", "{}"},
		{http.MethodPost, "transit/hash", "{}"},
		{http.MethodPost, "transit/random", "{}"},
		{http.MethodGet, "transit/backup/k", ""},
		{http.MethodPost, "transit/restore", "{}"},
		{http.MethodPost, "transit/cache-config", "{}"},
		{http.MethodPost, "transit/config/keys", "{}"},
		{http.MethodPost, "transit/derive-key/k", "{}"},
		{http.MethodGet, "transit/byok-export/a/b", ""},
		{http.MethodPost, "transit/keys/k/trim", "{}"},
		{http.MethodPost, "transit/keys/k/import_version", "{}"},
		{http.MethodPost, "transit/keys/k/csr", "{}"},
		{http.MethodPost, "transit/keys/k/set-certificate", "{}"},
		{http.MethodPost, "transit/keys/k/soft-delete", "{}"},
		{http.MethodPost, "transit/keys/k/soft-delete-restore", "{}"},
		{http.MethodPost, "transit/keys/k", `{"type":"chacha20-poly1305"}`},
		{http.MethodPost, "transit/keys/k", `{"type":"xchacha20-poly1305"}`},
		{http.MethodPost, "transit/keys/k", `{"type":"hmac"}`},
		{http.MethodPost, "transit/keys/k", `{"type":"managed_key"}`},
		{http.MethodPost, "transit/keys/k", `{"type":"mldsa-65"}`},
		{http.MethodPost, "transit/keys/k", `{"type":"ed25519","derived":true}`},
		{http.MethodPost, "transit/keys/k", `{"convergent_encryption":true,"derived":true}`},
		{http.MethodPost, "transit/encrypt/k", `{"batch_input":[]}`},
		{http.MethodPost, "transit/keys/p/import", `{"type":"rsa-2048","public_key":"x"}`},
		{http.MethodPost, "auth/token/create", `{"type":"batch"}`},
		{http.MethodPost, "auth/approle/role/r", `{"token_type":"batch"}`},
	} {
		if status := call(c.method, c.path, c.body, true); status != http.StatusNotImplemented {
			t.Errorf("%s %s %s answered %d, want 501", c.method, c.path, c.body, status)
		}
	}

	for _, path := range []string{"sys/leader", "sys/internal/specs/openapi", "sys/unseal"} {
		if status := call(http.MethodGet, path, "", false); status != http.StatusNotImplemented {
			t.Errorf("unauthenticated GET %s answered %d, want 501", path, status)
		}
	}
}

// A second Close returns at once: it used to wait for a result the first
// had already taken, hanging the test's cleanup.
func TestCloseTwice(t *testing.T) {
	t.Parallel()

	bao, err := baomem.Start()
	if err != nil {
		t.Fatal(err)
	}

	closed := make(chan error, 2)

	go func() {
		closed <- bao.Close()

		closed <- bao.Close()
	}()

	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()

	for range 2 {
		select {
		case err := <-closed:
			if err != nil {
				t.Fatal(err)
			}
		case <-timer.C:
			t.Fatal("Close did not return")
		}
	}
}

// Close returns at once while a client holds a connection it never sent a
// request on, and one kept idle after a request: http.Server.Shutdown alone
// waits five seconds for the first, stalling every test that closes.
func TestCloseDropsUnusedConnections(t *testing.T) {
	t.Parallel()

	bao, err := baomem.Start()
	if err != nil {
		t.Fatal(err)
	}

	silent, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(bao.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := silent.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})

	// The server accepts in order: once this request is answered, it holds
	// the silent connection too.
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, bao.URL+"/v1/sys/health", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		t.Fatal(err)
	}

	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}

	closed := make(chan error, 1)

	go func() { closed <- bao.Close() }()

	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()

	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-timer.C:
		t.Fatal("Close waited for connections with no request in flight")
	}
}
