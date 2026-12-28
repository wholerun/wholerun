package strictjson

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecode(t *testing.T) {
	t.Parallel()
	for _, s := range []string{``, `null null`, `{"a":1,"a":2}`, `{"x":[{"a":1,"a":2}]}`, `"\ud800"`, `"\udfff"`, `"\ud800\u0041"`, `"\ud800\ud800"`, string([]byte{'"', 0xff, '"'}), strings.Repeat("[", 101) + strings.Repeat("]", 101), `01`, `1.`, `[1,]`} {
		if _, err := Decode([]byte(s)); err == nil {
			t.Errorf("accepted invalid JSON case of length %d", len(s))
		}
	}
	for _, s := range []string{`null`, `[]`, `{}`, `"\ud800\udc00"`, `"\\ud800"`, strings.Repeat("[", 100) + strings.Repeat("]", 100), `{"a":1,"A":2}`} {
		if _, err := Decode([]byte(s)); err != nil {
			t.Errorf("valid JSON rejected: %v", err)
		}
	}
	s := `[9007199254740993,1.00,1e999999,-0,"<>&"]`
	v, err := Decode([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encode(v)
	if err != nil || string(b) != s {
		t.Fatal("literal round trip failed")
	}
	if v.([]any)[0].(json.Number).String() != "9007199254740993" {
		t.Fatal("number lost")
	}
}

func TestInto(t *testing.T) {
	t.Parallel()
	// config gives Into a fixed schema for alias and unknown-field checks.
	type config struct {
		Field  int `json:"field"`
		Nested any `json:"nested"`
	}
	for _, s := range []string{`null`, `{"field":1,"Field":2}`, `{"field":1,"extra":2}`, `{"nested":{"s":1,"S":2}}`, `{"nested":{"K":1,"\u212a":2}}`, `{"field":"private"}`} {
		var c config
		if err := Into([]byte(s), &c); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal("schema validation or error redaction failed")
		}
	}
	var c config
	if err := Into([]byte(`{"field":1}`), &c); err != nil || c.Field != 1 {
		t.Fatal("valid schema refused")
	}
}

func FuzzDecode(f *testing.F) {
	for _, s := range []string{`null`, `{"a":[1.00,"\ud800\udc00"]}`, `{"a":1,"a":2}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := Decode(b)
		if err != nil {
			return
		}
		out, err := Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = Decode(out); err != nil {
			t.Fatal(err)
		}
	})
}
