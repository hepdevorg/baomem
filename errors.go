package baomem

import (
	"fmt"
	"net/http"
	"strings"
)

// apiError is an error answer: OpenBao's {"errors": [...]} with a status.
type apiError struct {
	status   int
	messages []string
}

func (e *apiError) Error() string { return strings.Join(e.messages, "; ") }

// userError is what OpenBao answers for a request it refuses: 400 and the
// message as is.
func userError(format string, args ...any) *apiError {
	return &apiError{status: http.StatusBadRequest, messages: []string{fmt.Sprintf(format, args...)}}
}

// internalError is what OpenBao answers when a backend returns a plain Go
// error: 500, and the message in go-multierror's format.
func internalError(format string, args ...any) *apiError {
	return &apiError{status: http.StatusInternalServerError, messages: []string{multi(fmt.Sprintf(format, args...))}}
}

// multi formats one error as go-multierror does.
func multi(message string) string { return "1 error occurred:\n\t* " + message + "\n\n" }

var (
	// errDenied refuses a valid token the operation.
	errDenied = &apiError{status: http.StatusForbidden, messages: []string{multi("permission denied")}}
	// errNoToken refuses a missing, unknown, expired or spent token.
	errNoToken = &apiError{status: http.StatusForbidden, messages: []string{"permission denied"}}
	// errNotFound is a read of nothing.
	errNotFound = &apiError{status: http.StatusNotFound, messages: []string{}}
	// errUnsupportedPath is a path a mount does not serve.
	errUnsupportedPath = &apiError{status: http.StatusNotFound, messages: []string{multi("unsupported path")}}
	// errUnsupportedOperation is a method a path does not serve.
	errUnsupportedOperation = &apiError{
		status: http.StatusMethodNotAllowed, messages: []string{multi("unsupported operation")},
	}
	errInNamespace = userError("operation unavailable in namespaces")
	errNoNamespace = &apiError{status: http.StatusNotFound, messages: []string{"namespace not found"}}
)

func noHandler(path string) *apiError {
	return &apiError{
		status:   http.StatusNotFound,
		messages: []string{fmt.Sprintf("no handler for route %q. route entry not found.", path)},
	}
}

// notImplemented refuses a request OpenBao serves and baomem does not.
func notImplemented(what string) *apiError {
	return &apiError{status: http.StatusNotImplemented, messages: []string{"baomem: " + what + " is not implemented"}}
}
