package baomem

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// fields reads request parameters with the weak typing of OpenBao's field
// schemas: numbers and booleans may arrive as strings and the reverse.
type fields map[string]any

func (f fields) has(key string) bool {
	_, ok := f[key]

	return ok
}

func conversion(key string, value any, err error) *apiError {
	return userError("error converting input %v for field %q: %v", value, key, err)
}

func (f fields) text(key string) (string, *apiError) {
	switch v := f[key].(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	case json.Number:
		return v.String(), nil
	case bool:
		return strconv.FormatBool(v), nil
	default:
		return "", conversion(key, v, fmt.Errorf("expected a string, got %T", v))
	}
}

func (f fields) boolean(key string, fallback bool) (bool, *apiError) {
	switch v := f[key].(type) {
	case nil:
		return fallback, nil
	case bool:
		return v, nil
	case json.Number:
		n, err := v.Float64()
		if err != nil {
			return false, conversion(key, v, err)
		}

		return n != 0, nil
	case string:
		if v == "" {
			return false, nil
		}

		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, conversion(key, v, err)
		}

		return b, nil
	default:
		return false, conversion(key, v, fmt.Errorf("expected a boolean, got %T", v))
	}
}

func (f fields) integer(key string, fallback int) (int, *apiError) {
	switch v := f[key].(type) {
	case nil:
		return fallback, nil
	case json.Number:
		n, err := strconv.Atoi(v.String())
		if err != nil {
			return 0, conversion(key, v, err)
		}

		return n, nil
	case string:
		if v == "" {
			return fallback, nil
		}

		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, conversion(key, v, err)
		}

		return n, nil
	default:
		return 0, conversion(key, v, fmt.Errorf("expected an integer, got %T", v))
	}
}

// duration reads seconds as a number or a string, or a Go duration with an
// optional day suffix, as OpenBao's TypeDurationSecond does.
func (f fields) duration(key string) (time.Duration, *apiError) {
	value, ok := f[key]
	if !ok || value == nil {
		return 0, nil
	}

	d, err := parseDuration(value)
	if err != nil {
		return 0, conversion(key, value, err)
	}

	return d, nil
}

func parseDuration(value any) (time.Duration, error) {
	switch v := value.(type) {
	case json.Number:
		n, err := strconv.ParseInt(v.String(), 10, 64)
		if err != nil {
			return 0, err
		}

		return time.Duration(n) * time.Second, nil
	case string:
		if v == "" {
			return 0, nil
		}

		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return time.Duration(n) * time.Second, nil
		}

		if days, ok := strings.CutSuffix(v, "d"); ok {
			n, err := strconv.ParseInt(days, 10, 64)
			if err != nil {
				return 0, err
			}

			return time.Duration(n) * 24 * time.Hour, nil
		}

		return time.ParseDuration(v)
	default:
		return 0, fmt.Errorf("expected a duration, got %T", v)
	}
}

// list reads a list of strings or one comma-separated string.
func (f fields) list(key string) ([]string, *apiError) {
	var items []string

	switch v := f[key].(type) {
	case nil:
		return nil, nil
	case string:
		items = strings.Split(v, ",")
	case []any:
		items = make([]string, 0, len(v))

		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, conversion(key, v, fmt.Errorf("expected strings, got %T", item))
			}

			items = append(items, s)
		}
	default:
		return nil, conversion(key, v, fmt.Errorf("expected a list, got %T", v))
	}

	out := items[:0]

	for _, item := range items {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}

	return out, nil
}

// metadata reads a map of strings, or a JSON object encoded as a string.
func (f fields) metadata(key string) (map[string]string, *apiError) {
	value := f[key]
	if s, ok := value.(string); ok && s != "" {
		var decoded map[string]any
		if err := json.Unmarshal([]byte(s), &decoded); err != nil {
			return nil, conversion(key, s, err)
		}

		value = decoded
	}

	object, ok := value.(map[string]any)
	if !ok {
		if value == nil || value == "" {
			return nil, nil
		}

		return nil, conversion(key, value, fmt.Errorf("expected a map, got %T", value))
	}

	out := make(map[string]string, len(object))

	for k, v := range object {
		s, ok := v.(string)
		if !ok {
			return nil, conversion(key, value, fmt.Errorf("expected string values, got %T", v))
		}

		out[k] = s
	}

	return out, nil
}

// cidrs reads a list of CIDR blocks or addresses.
func (f fields) cidrs(key string) ([]netip.Prefix, *apiError) {
	items, err := f.list(key)
	if err != nil {
		return nil, err
	}

	out := make([]netip.Prefix, 0, len(items))

	for _, item := range items {
		prefix, parseErr := netip.ParsePrefix(item)
		if parseErr != nil {
			addr, addrErr := netip.ParseAddr(item)
			if addrErr != nil {
				return nil, userError("error parsing address %q: Unable to convert %q to an IPv4 or IPv6 address, "+
					"or a UNIX Socket", item, item)
			}

			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}

		out = append(out, prefix)
	}

	return out, nil
}

// blocks reads key's CIDR blocks, which unlike cidrs need a prefix length;
// kind names them in the error.
func (f fields) blocks(key, kind string) ([]string, *apiError) {
	items, failure := f.list(key)
	if failure != nil {
		return nil, failure
	}

	for _, item := range items {
		if _, err := netip.ParsePrefix(item); err != nil {
			return nil, internalError("failed to validate %sCIDR blocks: invalid CIDR address: %s", kind, item)
		}
	}

	return items, nil
}

func allowed(prefixes []netip.Prefix, addr netip.Addr) bool {
	if len(prefixes) == 0 {
		return true
	}

	for _, p := range prefixes {
		if p.Contains(addr.Unmap()) {
			return true
		}
	}

	return false
}

// hostCIDRs formats CIDR blocks as OpenBao shows token bound CIDRs: a
// single-address block as the bare address.
func hostCIDRs(prefixes []netip.Prefix) []string {
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		if p.IsSingleIP() {
			out[i] = p.Addr().String()
		} else {
			out[i] = p.String()
		}
	}

	return out
}

func seconds(d time.Duration) int64 { return int64(d / time.Second) }

func timeText(t time.Time) string { return t.Format(time.RFC3339Nano) }
