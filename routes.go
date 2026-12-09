package baomem

import (
	"maps"
	"strings"
)

// routeTable is what a namespace routes: its secrets engines, its auth
// methods and the names of its child namespaces. Tables are immutable; a
// change swaps in a new one, so a conflict check and the change it guards
// are one atomic step.
type routeTable struct {
	secrets  map[string]*mount
	auths    map[string]*mount
	children map[string]bool
}

func (t *routeTable) clone() *routeTable {
	return &routeTable{secrets: maps.Clone(t.secrets), auths: maps.Clone(t.auths), children: maps.Clone(t.children)}
}

func (ns *namespace) routes() *routeTable { return ns.table.Load() }

// change applies edit to a copy of the table and swaps it in, retrying when
// another change won the race.
func (ns *namespace) change(edit func(*routeTable) *apiError) *apiError {
	for {
		current := ns.table.Load()
		next := current.clone()

		if failure := edit(next); failure != nil {
			return failure
		}

		if ns.table.CompareAndSwap(current, next) {
			return nil
		}
	}
}

// overlaps reports a path of paths that is path itself, above it or below it.
func overlaps(paths map[string]*mount, path string) (string, bool) {
	for existing := range paths {
		if strings.HasPrefix(existing, path) || strings.HasPrefix(path, existing) {
			return existing, true
		}
	}

	return "", false
}

// childConflict is the router conflict of mounting path in ns over a child
// namespace: the child's first builtin mount when path is the child's own,
// the child itself when path is inside it.
func childConflict(ns *namespace, table *routeTable, path string) (string, bool) {
	for child := range table.children {
		switch {
		case strings.HasPrefix(child, path):
			return ns.path + child + "auth/token/", true
		case strings.HasPrefix(path, child):
			return ns.path + child, true
		}
	}

	return "", false
}

func longestMount(mounts map[string]*mount, path string) (*mount, string, bool) {
	var best *mount

	for key, m := range mounts {
		if (strings.HasPrefix(path, key) || path+"/" == key) && (best == nil || len(key) > len(best.path)) {
			best = m
		}
	}

	if best == nil {
		return nil, "", false
	}

	rest := strings.TrimPrefix(path, best.path)
	if path+"/" == best.path {
		rest = ""
	}

	return best, rest, true
}
