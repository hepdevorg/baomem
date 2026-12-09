//go:build contract

package contract

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// TestOpenBao runs the contract against a real `bao server -dev`, the
// binary BAOMEM_BAO names (make contract fetches the pinned release).
func TestOpenBao(t *testing.T) {
	target := startOpenBao(t, 0)
	Run(t, func(testing.TB) Target { return target })
}

// startOpenBao starts `bao server -dev` on a loopback port (offset ports
// into with-test-lock's block, when there is one) until the test ends.
func startOpenBao(t *testing.T, offset int) Target {
	t.Helper()

	binary, ok := os.LookupEnv("BAOMEM_BAO")
	if !ok || binary == "" {
		t.Fatal("BAOMEM_BAO must name the bao binary; run make contract")
	}

	address := "127.0.0.1:" + freePort(t, offset)
	root := randomHex(t)

	ctx, cancel := context.WithCancel(context.Background())
	//nolint:gosec // The contract runs the bao binary the caller names in BAOMEM_BAO.
	server := exec.CommandContext(ctx, binary, "server", "-dev", "-dev-root-token-id="+root,
		"-dev-listen-address="+address)
	// A clean environment: no BAO_* or VAULT_* setting of the caller leaks in,
	// and the dev server's token helper writes into a scratch home.
	server.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
	server.Stdout, server.Stderr = os.Stderr, os.Stderr

	if err := server.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		cancel()

		if err := server.Wait(); err != nil && ctx.Err() == nil {
			t.Errorf("bao server -dev: %v", err)
		}
	})

	target := Target{
		Address:   "http://" + address,
		RootToken: root,
		Advance: func(d time.Duration) {
			timer := time.NewTimer(d)
			defer timer.Stop()

			<-timer.C
		},
	}
	waitHealthy(t, target.Address)

	return target
}

func freePort(t *testing.T, offset int) string {
	t.Helper()

	if base, ok := os.LookupEnv("HEP_GATE_PORT_BASE"); ok && base != "" {
		port, err := strconv.Atoi(base)
		if err != nil {
			t.Fatalf("HEP_GATE_PORT_BASE %q", base)
		}

		return strconv.Itoa(port + offset)
	}

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %v", listener.Addr())
	}

	port := addr.Port

	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	return strconv.Itoa(port)
}

func randomHex(t *testing.T) string {
	t.Helper()

	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}

	return hex.EncodeToString(b[:])
}

func waitHealthy(t *testing.T, address string) {
	t.Helper()

	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()

	for {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address+"/v1/sys/health", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}

		if response, err := http.DefaultClient.Do(request); err == nil {
			if err := response.Body.Close(); err != nil {
				t.Fatal(err)
			}

			if response.StatusCode == http.StatusOK {
				return
			}
		}

		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatal("bao server -dev did not become healthy within 30s")
		}
	}
}
