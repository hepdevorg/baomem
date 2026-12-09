package baomem

import (
	"slices"
	"strings"
)

// The paths below are those OpenBao 2.7.3 serves (its
// sys/internal/specs/openapi) and baomem does not: they answer 501 rather
// than OpenBao's unknown-path 404, so a client never mistakes a gap for a
// refusal.
var (
	sysUnimplemented = []string{
		"audit-hash", "capabilities", "capabilities-accessor", "capabilities-self", "config", "control-group",
		"decode-token", "external-keys", "generate-root", "generate-root-token", "ha-status", "host-info",
		"in-flight-req", "init", "internal", "key-status", "leader", "leases", "locked-users", "loggers", "metrics",
		"mfa", "monitor", "plugins", "policy", "pprof", "quotas", "raw", "rekey", "remount", "rotate", "seal",
		"step-down", "tools", "unseal", "version-history", "workflows",
	}
	// sysUnauthenticated are the unimplemented sys paths OpenBao serves
	// without a token.
	sysUnauthenticated = []string{
		"init", "unseal", "leader", "decode-token", "mfa/validate", "internal/specs/openapi", "internal/ui/mounts",
		"internal/ui/namespaces",
	}
	namespaceActions   = []string{"seal", "unseal", "seal-status", "delete-sealed"}
	tokenUnimplemented = []string{"accessors", "renew-accessor", "revoke-orphan", "roles", "tidy"}
	roleFields         = []string{
		"bind-secret-id", "bound-cidr-list", "custom-secret-id", "local-secret-ids", "period", "policies",
		"secret-id-bound-cidrs", "secret-id-num-uses", "secret-id-ttl", "token-bound-cidrs", "token-max-ttl",
		"token-num-uses", "token-ttl",
	}
	transitUnimplemented = []string{
		"backup", "byok-export", "cache-config", "config", "derive-key", "hash", "hmac", "random", "restore",
	}
	transitKeyActions = []string{
		"csr",
		"import_version",
		"set-certificate",
		"soft-delete",
		"soft-delete-restore",
		"trim",
	}
)

func unimplementedRoute(path string, unauthenticated bool) *route {
	return &route{unauthenticated: unauthenticated, handle: func(*request) (*reply, *apiError) {
		return nil, notImplemented(path)
	}}
}

func firstSegment(path string) string {
	segment, _, _ := strings.Cut(path, "/")

	return segment
}

func lastSegment(path string) string { return path[strings.LastIndex(path, "/")+1:] }

// sysGap answers the route of an unimplemented sys path, or nil.
func sysGap(r *request) *route {
	rest := r.rest

	unimplemented := slices.Contains(sysUnimplemented, firstSegment(rest)) || strings.HasPrefix(rest, "audit/") ||
		rest == "wrapping/rewrap" || strings.HasPrefix(rest, "policies/detailed") ||
		strings.HasPrefix(rest, "policies/password") || strings.HasPrefix(rest, "namespaces/api-lock") ||
		((strings.HasPrefix(rest, "mounts/") || strings.HasPrefix(rest, "auth/")) && strings.HasSuffix(rest, "/tune")) ||
		(strings.HasPrefix(rest, "namespaces/") && strings.Count(rest, "/") > 1 &&
			slices.Contains(namespaceActions, lastSegment(rest)))
	if !unimplemented {
		return nil
	}

	open := false

	for _, path := range sysUnauthenticated {
		open = open || rest == path || strings.HasPrefix(rest, path+"/")
	}

	return unimplementedRoute(r.path, open)
}

func tokenGap(r *request) *route {
	if slices.Contains(tokenUnimplemented, firstSegment(r.rest)) || strings.HasPrefix(r.rest, "create/") {
		return unimplementedRoute(r.path, false)
	}

	return nil
}

func approleGap(r *request, parts []string) *route {
	switch {
	case parts[0] == "tidy",
		parts[0] == "role" && len(parts) == 3 && slices.Contains(roleFields, parts[2]):
		return unimplementedRoute(r.path, false)
	default:
		return nil
	}
}

func transitGap(r *request, parts []string) *route {
	switch {
	case slices.Contains(transitUnimplemented, parts[0]),
		parts[0] == "keys" && len(parts) == 3 && slices.Contains(transitKeyActions, parts[2]):
		return unimplementedRoute(r.path, false)
	default:
		return nil
	}
}
