// Package baomem is an in-process test double of OpenBao 2.7.3: an HTTP
// server on a loopback port that answers the OpenBao API for namespaces,
// tokens, ACL policies, AppRole, response wrapping and the transit secrets
// engine, with OpenBao's status codes and error messages. The contract
// package holds the behavior it shares with a real OpenBao.
package baomem

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/puzpuzpuz/xsync/v4"
)

// Server is one running double. Its state lives in memory and ends with it.
type Server struct {
	// URL is the server's origin, such as http://127.0.0.1:41234: what
	// OpenBao clients take as their address (BAO_ADDR).
	URL string
	// RootToken holds the root policy in the root namespace, like the root
	// token of `bao server -dev`.
	RootToken string

	core     *core
	server   *http.Server
	listener *closeOnce
	// conns holds each open connection's state, so Close can drop at once
	// the ones with no request in flight.
	conns *xsync.Map[net.Conn, http.ConnState]
	// served receives Serve's result once the server stops.
	served chan error
	closed atomic.Bool
}

// closeOnce is a listener whose Close acts once: Close shuts it before
// http.Server.Shutdown closes it again.
type closeOnce struct {
	net.Listener

	closed atomic.Bool
}

func (l *closeOnce) Close() error {
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}

	return l.Listener.Close()
}

// Option configures a server.
type Option func(*settings)

type settings struct {
	rootToken string
}

// WithRootToken sets the root token's ID, as -dev-root-token-id does.
func WithRootToken(token string) Option {
	return func(s *settings) { s.rootToken = token }
}

// Start starts a server on a loopback port; Close stops it.
func Start(options ...Option) (*Server, error) {
	s := settings{}
	for _, option := range options {
		option(&s)
	}

	if s.rootToken == "" {
		s.rootToken = "s." + randomString(24)
	}

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, errors.Join(errors.New("baomem: listen on a loopback port"), err)
	}

	c := newCore(s.rootToken)
	conns := xsync.NewMap[net.Conn, http.ConnState]()
	server := &Server{
		URL: "http://" + listener.Addr().String(), RootToken: s.rootToken, core: c,
		server: &http.Server{
			Handler: c, ReadHeaderTimeout: 10 * time.Second,
			ConnState: func(conn net.Conn, state http.ConnState) {
				if state == http.StateClosed || state == http.StateHijacked {
					conns.Delete(conn)
				} else {
					conns.Store(conn, state)
				}
			},
		},
		listener: &closeOnce{Listener: listener}, conns: conns, served: make(chan error, 1),
	}

	go func() { server.served <- server.server.Serve(server.listener) }()

	return server, nil
}

// New starts a server for one test and stops it when the test ends.
func New(t testing.TB, options ...Option) *Server {
	t.Helper()

	s, err := Start(options...)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})

	return s
}

// Advance moves the server's clock forward: tokens, secret IDs and
// wrapping tokens expire as if d had passed.
func (s *Server) Advance(d time.Duration) { s.core.offset.Add(int64(d)) }

// Close stops the server once its requests in flight finish, and drops its
// state; later calls do nothing. Connections with no request in flight,
// including ones a client opened and never used, close at once. Unlike httptest's servers it leaves
// http.DefaultTransport alone, so closing one double never breaks a request
// another test is making to another.
func (s *Server) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}

	// http.Server.Shutdown waits up to five seconds for a connection that
	// never sent a request, and clients keep spare ones open: accept no more,
	// and close every connection that is not serving a request.
	stopped := s.listener.Close()

	s.conns.Range(func(conn net.Conn, state http.ConnState) bool {
		if state != http.StateNew && state != http.StateIdle {
			return true
		}

		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			stopped = errors.Join(stopped, err)
		}

		return true
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := s.server.Shutdown(ctx); err != nil {
		stopped = errors.Join(stopped, err, s.server.Close())
	}

	if err := <-s.served; !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		return errors.Join(stopped, err)
	}

	return stopped
}

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// randomBytes answers n random bytes. crypto/rand's Read never fails; it
// would crash the program first.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}

	return b
}

func randomString(n int) string {
	b := randomBytes(n)

	for i := range b {
		b[i] = base62[int(b[i])%len(base62)]
	}

	return string(b)
}

func randomUUID() string {
	b := randomBytes(16)

	const hexDigits = "0123456789abcdef"

	out := make([]byte, 0, 36)

	for i, v := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out = append(out, '-')
		}

		out = append(out, hexDigits[v>>4], hexDigits[v&0xf])
	}

	return string(out)
}

func randomHex(n int) string { return randomUUID()[:n] }
