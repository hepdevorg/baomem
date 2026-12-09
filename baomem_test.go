package baomem_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptrace"
	"testing"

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
