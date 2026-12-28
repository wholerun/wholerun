// Package strictjson preserves the JSON values checked by rules (R8b).
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var errJSON = errors.New("invalid JSON")

// Decode rejects ambiguous or lossy JSON before rules inspect it (R8b).
func Decode(data []byte) (any, error) {
	if !utf8.Valid(data) || !validEscapes(data) {
		return nil, errJSON
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, err := value(d, 0)
	if err != nil {
		return nil, errJSON
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errJSON
	}
	return v, nil
}

// Encode forwards the exact number literals that rules checked (R8b).
func Encode(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, errJSON
	}
	return bytes.TrimSuffix(b.Bytes(), []byte{'\n'}), nil
}

// Into rejects folded field aliases and unknown fields in owned schemas.
func Into(data []byte, v any) error {
	x, err := Decode(data)
	if err != nil || x == nil || !uniqueFold(x) {
		return errJSON
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	d.UseNumber()
	if err = d.Decode(v); err != nil {
		return errJSON
	}
	return nil
}

func value(d *json.Decoder, depth int) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	c, ok := t.(json.Delim)
	if !ok {
		return t, nil
	}
	if depth >= 100 {
		return nil, errJSON
	}
	if c == '{' {
		m := make(map[string]any)
		for d.More() {
			k, keyErr := d.Token()
			if keyErr != nil {
				return nil, keyErr
			}
			s, ok := k.(string)
			if !ok {
				return nil, errJSON
			}
			if _, exists := m[s]; exists {
				return nil, errJSON
			}
			v, valueErr := value(d, depth+1)
			if valueErr != nil {
				return nil, valueErr
			}
			m[s] = v
		}
		t, err = d.Token()
		if err != nil || t != json.Delim('}') {
			return nil, errJSON
		}
		return m, nil
	}
	if c != '[' {
		return nil, errJSON
	}
	a := []any{}
	for d.More() {
		v, valueErr := value(d, depth+1)
		if valueErr != nil {
			return nil, valueErr
		}
		a = append(a, v)
	}
	t, err = d.Token()
	if err != nil || t != json.Delim(']') {
		return nil, errJSON
	}
	return a, nil
}

// validEscapes catches surrogate replacement that encoding/json otherwise permits.
func validEscapes(b []byte) bool {
	quoted := false
	for i := 0; i < len(b); i++ {
		if b[i] == '"' {
			quoted = !quoted
			continue
		}
		if !quoted || b[i] != '\\' {
			continue
		}
		i++
		if i >= len(b) {
			return false
		}
		if b[i] != 'u' {
			continue
		}
		n, ok := hex4(b, i+1)
		if !ok {
			return false
		}
		i += 4
		if n >= 0xdc00 && n <= 0xdfff {
			return false
		}
		if n < 0xd800 || n > 0xdbff {
			continue
		}
		if i+6 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
			return false
		}
		n, ok = hex4(b, i+3)
		if !ok || n < 0xdc00 || n > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}

func hex4(b []byte, start int) (uint16, bool) {
	if start+4 > len(b) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(b[start:start+4]), 16, 16)
	return uint16(n), err == nil
}

// uniqueFold rejects aliases that encoding/json would match to the same schema field.
func uniqueFold(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		keys := make(map[string]bool, len(x))
		for k, v := range x {
			// Use one representative for each Unicode case-fold cycle.
			folded := strings.Map(func(r rune) rune {
				min := r
				for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
					if next < min {
						min = next
					}
				}
				return min
			}, k)
			if keys[folded] {
				return false
			}
			keys[folded] = true
			if !uniqueFold(v) {
				return false
			}
		}
	case []any:
		for _, v := range x {
			if !uniqueFold(v) {
				return false
			}
		}
	}
	return true
}
