package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"wholerun.dev/internal/strictjson"
)

const MaxInteger int64 = 1<<53 - 1

// Path holds decoded JSON Pointer parts, so evaluation never reparses policy.
type Path []string

// ParsePath accepts array wildcards only for result paths (R9).
func ParsePath(pointer string, result bool) (Path, error) {
	if !strings.HasPrefix(pointer, "/") {
		return nil, errors.New("requires a JSON Pointer starting with /")
	}
	parts := strings.Split(pointer[1:], "/")
	for i, part := range parts {
		var decoded strings.Builder
		for j := 0; j < len(part); j++ {
			if part[j] != '~' {
				decoded.WriteByte(part[j])
				continue
			}
			j++
			if j == len(part) || (part[j] != '0' && part[j] != '1') {
				return nil, errors.New("invalid JSON Pointer escape")
			}
			if part[j] == '0' {
				decoded.WriteByte('~')
			} else {
				decoded.WriteByte('/')
			}
		}
		parts[i] = decoded.String()
		if !result && parts[i] == "*" {
			return nil, errors.New("argument path cannot contain a wildcard")
		}
	}
	return Path(parts), nil
}

type Limit struct {
	Sum Path
	Per Path
	Max int64
}

type Seen struct {
	Path Path
	Kind string
}

type Rule struct {
	Owner         Path
	OwnerRefusal  string
	Remember      map[string]Path
	Seen          []Seen
	Limit         *Limit
	Taints        bool
	UntaintedOnly bool
}

var kindName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var positiveInteger = regexp.MustCompile(`^[1-9][0-9]*$`)

func parseRule(tool string, fields map[string]json.RawMessage) (Rule, error) {
	var rule Rule
	for name, raw := range fields {
		v, err := strictjson.Decode(raw)
		if err != nil {
			return rule, fmt.Errorf("tools.%s.%s: invalid JSON", tool, name)
		}
		switch name {
		case "owner":
			rule.Owner, err = pathValue(v, true)
		case "owner_refusal":
			var ok bool
			rule.OwnerRefusal, ok = v.(string)
			if !ok || len(rule.OwnerRefusal) < 1 || len(rule.OwnerRefusal) > 500 || !utf8.ValidString(rule.OwnerRefusal) || strings.ContainsFunc(rule.OwnerRefusal, unicode.IsControl) || strings.TrimSpace(rule.OwnerRefusal) == "" {
				err = errors.New("requires 1 to 500 bytes of UTF-8 text without control characters, not just whitespace")
			}
		case "remember", "seen":
			m, ok := v.(map[string]any)
			if !ok || len(m) == 0 {
				err = errors.New("requires a nonempty object")
				break
			}
			if name == "remember" {
				rule.Remember = make(map[string]Path)
			} else {
				rule.Seen = make([]Seen, 0, len(m))
			}
			for key, value := range m {
				kind, pointer := key, value
				if name == "seen" {
					kind, ok = value.(string)
					pointer = key
					if !ok {
						err = errors.New("kind must be a string")
						break
					}
				}
				if !kindName.MatchString(kind) {
					err = errors.New("kind must match [A-Za-z0-9_-]{1,64}")
					break
				}
				var path Path
				path, err = pathValue(pointer, name == "remember")
				if err != nil {
					break
				}
				if name == "remember" {
					rule.Remember[kind] = path
				} else {
					rule.Seen = append(rule.Seen, Seen{Path: path, Kind: kind})
				}
			}
		case "limit":
			rule.Limit, err = parseLimit(v)
		case "taints", "untainted_only":
			if v != true {
				err = errors.New("only true is accepted; leave it out for false")
				break
			}
			if name == "taints" {
				rule.Taints = true
			} else {
				rule.UntaintedOnly = true
			}
		default:
			err = errors.New("unknown rule")
		}
		if err != nil {
			return rule, fmt.Errorf("tools.%s.%s: %s", tool, name, err)
		}
	}
	if rule.OwnerRefusal != "" && rule.Owner == nil {
		return rule, fmt.Errorf("tools.%s.owner_refusal: requires owner", tool)
	}
	if rule.Taints && rule.UntaintedOnly {
		return rule, fmt.Errorf("tools.%s.taints: cannot combine with untainted_only", tool)
	}
	if rule.Limit != nil && rule.Limit.Per != nil {
		found := false
		for _, seen := range rule.Seen {
			if slices.Equal(seen.Path, rule.Limit.Per) {
				found = true
				break
			}
		}
		if !found {
			return rule, fmt.Errorf("tools.%s.limit.per: requires seen on the same path (R8a)", tool)
		}
	}
	return rule, nil
}

func pathValue(v any, result bool) (Path, error) {
	s, ok := v.(string)
	if !ok {
		return nil, errors.New("path must be a string")
	}
	return ParsePath(s, result)
}

func parseLimit(v any) (*Limit, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("requires an object")
	}
	limit := &Limit{}
	for key, value := range m {
		var err error
		switch key {
		case "sum":
			limit.Sum, err = pathValue(value, false)
		case "per":
			limit.Per, err = pathValue(value, false)
		case "max":
			n, ok := value.(json.Number)
			if !ok || !positiveInteger.MatchString(string(n)) {
				err = errors.New("max requires an integer from 1 to 2^53-1")
				break
			}
			limit.Max, err = strconv.ParseInt(string(n), 10, 64)
			if err != nil || limit.Max > MaxInteger {
				err = errors.New("max requires an integer from 1 to 2^53-1")
			}
		default:
			err = errors.New("unknown limit key")
		}
		if err != nil {
			return nil, err
		}
	}
	if limit.Sum == nil || limit.Max == 0 {
		return nil, errors.New("sum and max are required")
	}
	return limit, nil
}
