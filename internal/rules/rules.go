// Package rules checks policy values without I/O or run state.
package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/strictjson"
)

// Value keeps type as well as content in the seen identity (R13).
type Value struct {
	Kind string
	JSON string
}

// Admission contains the checks and reservation for one atomic call (R5).
type Admission struct {
	Seen     []Value
	LimitKey string
	Amount   int64
}

var integer = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// Arguments extracts the inputs to an atomic admission, before a call is sent.
func Arguments(fullName string, rule settings.Rule, arguments any) (Admission, error) {
	var admission Admission
	for _, seen := range rule.Seen {
		values, ok := argument(arguments, seen.Path)
		if !ok || len(values) != 1 || !identity(values[0]) {
			return Admission{}, errors.New("seen: unreadable argument")
		}
		encoded, err := strictjson.Encode(values[0])
		if err != nil {
			return Admission{}, errors.New("seen: unreadable argument")
		}
		admission.Seen = append(admission.Seen, Value{Kind: seen.Kind, JSON: string(encoded)})
	}
	if rule.Limit == nil {
		return admission, nil
	}
	values, ok := argument(arguments, rule.Limit.Sum)
	if !ok || len(values) != 1 {
		return Admission{}, errors.New("limit.sum: unreadable argument")
	}
	number, ok := values[0].(json.Number)
	amount, valid := whole(number)
	if !ok || !valid || amount <= 0 {
		return Admission{}, errors.New("limit.sum: unreadable argument")
	}
	key := []any{fullName}
	if rule.Limit.Per != nil {
		values, ok = argument(arguments, rule.Limit.Per)
		if !ok || len(values) != 1 || !identity(values[0]) {
			return Admission{}, errors.New("limit.per: unreadable argument")
		}
		// R8a: seen stays typed (R13), but both ID types must spend one total.
		key = append(key, fmt.Sprint(values[0]))
	}
	encoded, err := strictjson.Encode(key)
	if err != nil {
		return Admission{}, errors.New("limit: unreadable argument")
	}
	admission.LimitKey, admission.Amount = string(encoded), amount
	return admission, nil
}

// Argument paths reject aliases because struct decoders can fold keys differently (R8b).
func argument(value any, path settings.Path) ([]any, bool) {
	for _, part := range path {
		if object, ok := value.(map[string]any); ok {
			for key := range object {
				if key != part && strings.EqualFold(key, part) {
					return nil, false
				}
			}
		}
		found, ok := resolve(value, settings.Path{part})
		if !ok || len(found) != 1 {
			return nil, false
		}
		value = found[0]
	}
	return []any{value}, true
}

func whole(n json.Number) (int64, bool) {
	if !integer.MatchString(string(n)) {
		return 0, false
	}
	v, err := strconv.ParseInt(string(n), 10, 64)
	return v, err == nil && v >= -settings.MaxInteger && v <= settings.MaxInteger
}

func identity(v any) bool {
	switch x := v.(type) {
	case string:
		return true
	case json.Number:
		_, ok := whole(x)
		return ok && x != "-0"
	default:
		return false
	}
}

// Block marks nontext content explicitly, including empty text blocks.
type Block struct {
	Text   string
	IsText bool
}

// Copies distinguishes absent structured content from a present JSON null.
type Copies struct {
	Structured    any
	HasStructured bool
	Content       []Block
}

// Checked holds only releasable copies and values to persist before release (R14).
type Checked struct {
	Copies     Copies
	Remembered []Value
}

// Result withholds all copies if any owner check fails (R9, R10).
// With an owner rule, Structured is re-encoded json.RawMessage and text is re-encoded JSON.
func Result(rule settings.Rule, principal string, copies Copies) (Checked, error) {
	output := Checked{Copies: copies}
	if rule.Owner != nil {
		output.Copies.Content = append([]Block(nil), copies.Content...)
	}
	readable, checkedCopies, err := readCopies(rule, output.Copies)
	if err != nil {
		return Checked{}, err
	}
	output.Copies = checkedCopies
	if rule.Owner != nil {
		if len(readable) == 0 {
			return Checked{}, errors.New("owner: missing")
		}
		if err := checkOwner(rule.Owner, principal, readable); err != nil {
			return Checked{}, err
		}
		if copies.HasStructured {
			encoded, err := strictjson.Encode(copies.Structured)
			if err != nil {
				return Checked{}, errors.New("owner: unreadable")
			}
			output.Copies.Structured = json.RawMessage(encoded)
		}
	}
	output.Remembered = collectValues(rule, readable)
	return output, nil
}

func readCopies(rule settings.Rule, copies Copies) ([]any, Copies, error) {
	var readable []any
	if copies.HasStructured {
		readable = append(readable, copies.Structured)
	}
	for i, block := range copies.Content {
		if !block.IsText {
			if rule.Owner != nil {
				return nil, copies, errors.New("owner: unreadable")
			}
			continue
		}
		value, err := strictjson.Decode([]byte(block.Text))
		if err != nil {
			if rule.Owner != nil {
				return nil, copies, errors.New("owner: unreadable")
			}
			continue
		}
		readable = append(readable, value)
		if rule.Owner != nil {
			encoded, err := strictjson.Encode(value)
			if err != nil {
				return nil, copies, errors.New("owner: unreadable")
			}
			copies.Content[i].Text = string(encoded)
		}
	}
	return readable, copies, nil
}

func checkOwner(path settings.Path, principal string, readable []any) error {
	for _, copy := range readable {
		owners, ok := resolve(copy, path)
		if !ok {
			return errors.New("owner: missing")
		}
		for _, owner := range owners {
			s, ok := owner.(string)
			if !ok {
				return errors.New("owner: unreadable")
			}
			if s != principal {
				return errors.New("owner: foreign")
			}
		}
	}
	return nil
}

func collectValues(rule settings.Rule, readable []any) []Value {
	var remembered []Value
	for _, copy := range readable {
		for kind, path := range rule.Remember {
			values, _ := resolve(copy, path)
			for _, value := range values {
				if !identity(value) {
					continue
				}
				encoded, err := strictjson.Encode(value)
				if err == nil {
					remembered = append(remembered, Value{Kind: kind, JSON: string(encoded)})
				}
			}
		}
	}
	return remembered
}

func resolve(value any, path settings.Path) ([]any, bool) {
	if len(path) == 0 {
		return []any{value}, true
	}
	if path[0] == "*" {
		array, ok := value.([]any)
		if !ok {
			return nil, false
		}
		var values []any
		complete := true
		for _, item := range array {
			found, ok := resolve(item, path[1:])
			if !ok {
				complete = false
			}
			values = append(values, found...)
		}
		return values, complete
	}
	switch x := value.(type) {
	case map[string]any:
		child, ok := x[path[0]]
		if !ok {
			return nil, false
		}
		return resolve(child, path[1:])
	case []any:
		part := path[0]
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return nil, false
		}
		for _, c := range part {
			if c < '0' || c > '9' {
				return nil, false
			}
		}
		index, err := strconv.ParseUint(part, 10, 64)
		if err != nil || index >= uint64(len(x)) {
			return nil, false
		}
		return resolve(x[index], path[1:])
	default:
		return nil, false
	}
}
