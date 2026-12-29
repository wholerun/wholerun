package rules

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"wholerun.dev/internal/settings"
	"wholerun.dev/internal/strictjson"
)

func path(raw string) settings.Path {
	p, err := settings.ParsePath(raw, true)
	if err != nil {
		panic(err)
	}
	return p
}
func decoded(t *testing.T, raw string) any {
	t.Helper()
	v, err := strictjson.Decode([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func text(raw string) Block { return Block{Text: raw, IsText: true} }

func TestArguments(t *testing.T) {
	t.Parallel()
	rule := settings.Rule{Seen: []settings.Seen{{Path: path("/id"), Kind: "order"}}, Limit: &settings.Limit{Sum: path("/amount"), Per: path("/id"), Max: 10000}}
	for _, id := range []string{`"9000"`, `9000`, `-9000`, `0`, `-0`, `9007199254740991`, `-9007199254740991`, `null`, `true`, `{}`, `[]`, `9000.0`, `9e3`, `9007199254740992`, `-9007199254740992`} {
		t.Run("id="+id, func(t *testing.T) {
			t.Parallel()
			got, err := Arguments("shop/refund", rule, decoded(t, `{"id":`+id+`,"amount":1}`))
			valid := id == `"9000"` || id == `9000` || id == `-9000` || id == `0` || id == `9007199254740991` || id == `-9007199254740991`
			if (err == nil) != valid {
				t.Fatalf("unexpected error: %v", err)
			}
			if valid && (got.Seen[0].JSON != id || got.Seen[0].Kind != "order" || got.LimitKey != `["shop/refund","`+strings.Trim(id, `"`)+`"]` || got.Amount != 1) {
				t.Fatal("incorrect admission")
			}
		})
	}
	for _, amount := range []string{`1`, `9007199254740991`, `"9000"`, `9000.0`, `9e3`, `-1`, `0`, `-0`, `null`, `true`, `{}`, `[]`, `9007199254740992`} {
		t.Run("amount="+amount, func(t *testing.T) {
			t.Parallel()
			_, err := Arguments("shop/refund", rule, decoded(t, `{"id":1,"amount":`+amount+`}`))
			if (err == nil) != (amount == `1` || amount == `9007199254740991`) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
	for _, raw := range []string{`{}`, `{"ID":1,"amount":1}`, `{"id":1,"Amount":1}`} {
		if _, err := Arguments("shop/refund", rule, decoded(t, raw)); err == nil {
			t.Fatal("missing or case variant accepted")
		}
	}
	// Exercise per independently of the loader's seen requirement.
	limit := *rule.Limit
	perRule := settings.Rule{Limit: &limit}
	if _, err := Arguments("shop/refund", perRule, decoded(t, `{"id":{},"amount":1}`)); err == nil || !strings.Contains(err.Error(), "limit.per") {
		t.Fatal("invalid per accepted")
	}
	perRule.Limit.Per = nil
	got, err := Arguments("shop/refund", perRule, decoded(t, `{"amount":1}`))
	if err != nil || got.LimitKey != `["shop/refund"]` {
		t.Fatal("whole-run limit key")
	}
	if got, err := Arguments("shop/refund", settings.Rule{}, nil); err != nil || !reflect.DeepEqual(got, Admission{}) {
		t.Fatal("rule off")
	}
}

// Numeric -0 would give zero a second spelling in seen storage and limit keys.
func TestNegativeZeroIdentity(t *testing.T) {
	t.Parallel()
	for _, rule := range []settings.Rule{
		{Seen: []settings.Seen{{Path: path("/id"), Kind: "order"}}},
		{Limit: &settings.Limit{Sum: path("/amount"), Per: path("/id"), Max: 10000}},
	} {
		if _, err := Arguments("shop/refund", rule, decoded(t, `{"id":-0,"amount":1}`)); err == nil {
			t.Fatal("numeric -0 accepted as identity")
		}
		for _, id := range []string{`0`, `"0"`, `"-0"`} {
			if _, err := Arguments("shop/refund", rule, decoded(t, `{"id":`+id+`,"amount":1}`)); err != nil {
				t.Fatal("valid zero identity refused")
			}
		}
	}
	rule := settings.Rule{Remember: map[string]settings.Path{"order": path("/ids/*")}}
	got, err := Result(rule, "", Copies{HasStructured: true, Structured: decoded(t, `{"ids":[-0,0,"0","-0"]}`), Content: []Block{text(`{"ids":[-0]}`)}})
	want := []Value{{Kind: "order", JSON: `0`}, {Kind: "order", JSON: `"0"`}, {Kind: "order", JSON: `"-0"`}}
	if err != nil || !reflect.DeepEqual(got.Remembered, want) {
		t.Fatal("numeric -0 remembered or valid zero identity lost")
	}
}

func TestResult(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, pointer string
		copies        Copies
		reason        string
	}{
		{"text", "/owner", Copies{Content: []Block{text(` { "owner" : "allowed" } `)}}, ""},
		{"unrelated field", "/owner", Copies{Content: []Block{text(`{"owner":"allowed","other_owner":"foreign"}`)}}, ""},
		{"both checked", "/owner", Copies{HasStructured: true, Structured: map[string]any{"owner": "allowed"}, Content: []Block{text(`{"owner":"allowed"}`)}}, ""},
		{"none", "/owner", Copies{}, "missing"},
		{"nontext", "/owner", Copies{Content: []Block{{}}}, "unreadable"},
		{"duplicate", "/owner", Copies{Content: []Block{text(`{"owner":"allowed","owner":"foreign"}`)}}, "unreadable"},
		{"malformed", "/owner", Copies{Content: []Block{text(`{`)}}, "unreadable"},
		{"case", "/owner", Copies{Content: []Block{text(`{"Owner":"allowed"}`)}}, "missing"},
		{"second", "/owner", Copies{Content: []Block{text(`{"owner":"allowed"}`), text(`{"owner":"foreign"}`)}}, "foreign"},
		{"structured foreign", "/owner", Copies{HasStructured: true, Structured: map[string]any{"owner": "foreign"}, Content: []Block{text(`{"owner":"allowed"}`)}}, "foreign"},
		{"text foreign", "/owner", Copies{HasStructured: true, Structured: map[string]any{"owner": "allowed"}, Content: []Block{text(`{"owner":"foreign"}`)}}, "foreign"},
		{"structured null", "/owner", Copies{HasStructured: true}, "missing"},
		{"structured only", "/owner", Copies{HasStructured: true, Structured: map[string]any{"owner": "allowed"}}, ""},
		{"last item", "/items/*/owner", Copies{Content: []Block{text(`{"items":[{"owner":"allowed"},{"owner":"foreign"}]}`)}}, "foreign"},
		{"missing item", "/items/*/owner", Copies{Content: []Block{text(`{"items":[{"owner":"allowed"},{}]}`)}}, "missing"},
		{"empty", "/items/*/owner", Copies{Content: []Block{text(`{"items":[]}`)}}, ""},
		{"nested lists", "/items/*/children/*/owner", Copies{Content: []Block{text(`{"items":[{"children":[]},{"children":[{"owner":"allowed"}]}]}`)}}, ""},
		{"empty and foreign", "/items/*/owner", Copies{Content: []Block{text(`{"items":[]}`), text(`{"items":[{"owner":"foreign"}]}`)}}, "foreign"},
		{"object wildcard", "/items/*/owner", Copies{Content: []Block{text(`{"items":{}}`)}}, "missing"},
		{"missing wildcard prefix", "/items/*/owner", Copies{Content: []Block{text(`{}`)}}, "missing"},
		{"escaped", "/a~1b/~0owner", Copies{Content: []Block{text(`{"a/b":{"~owner":"allowed"}}`)}}, ""},
		{"index", "/items/0/owner", Copies{Content: []Block{text(`{"items":[{"owner":"allowed"}]}`)}}, ""},
		{"index zero prefix", "/items/00/owner", Copies{Content: []Block{text(`{"items":[{"owner":"allowed"}]}`)}}, "missing"},
	}
	for _, value := range []string{`1`, `null`, `{}`, `[]`, `true`} {
		cases = append(cases, struct {
			name, pointer string
			copies        Copies
			reason        string
		}{"owner " + value, "/owner", Copies{Content: []Block{text(`{"owner":` + value + `}`)}}, "unreadable"})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := Result(settings.Rule{Owner: path(tc.pointer)}, "allowed", tc.copies)
			if tc.reason != "" {
				if err == nil || !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("wanted %s, got %v", tc.reason, err)
				}
				if !reflect.DeepEqual(got, Checked{}) {
					t.Fatal("released withheld result")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, block := range got.Copies.Content {
				if !json.Valid([]byte(block.Text)) {
					t.Fatal("unchecked text")
				}
			}
			if got.Copies.HasStructured {
				if _, ok := got.Copies.Structured.(json.RawMessage); !ok {
					t.Fatal("structured not re-encoded")
				}
			}
			if tc.name == "text" && got.Copies.Content[0].Text != `{"owner":"allowed"}` {
				t.Fatal("original bytes forwarded")
			}
		})
	}
}

func TestRemember(t *testing.T) {
	t.Parallel()
	rule := settings.Rule{Owner: path("/owner"), Remember: map[string]settings.Path{"order": path("/id")}}
	copies := Copies{HasStructured: true, Structured: decoded(t, `{"owner":"allowed","id":1}`), Content: []Block{text(`{"owner":"allowed","id":"1"}`)}}
	got, err := Result(rule, "allowed", copies)
	if err != nil || len(got.Remembered) != 2 || got.Remembered[0].JSON != `1` || got.Remembered[1].JSON != `"1"` {
		t.Fatal("copies not remembered with types")
	}
	copies.Content = append(copies.Content, text(`{"owner":"foreign","id":2}`))
	if got, err := Result(rule, "allowed", copies); err == nil || len(got.Remembered) != 0 {
		t.Fatal("remembered before owner check")
	}
	rule.Owner = nil
	copies.Content = append(copies.Content, Block{}, text(`not JSON`), text(`{"id":null}`), text(`{"id":{}}`), text(`{}`))
	got, err = Result(rule, "allowed", copies)
	if err != nil || len(got.Remembered) != 3 || !reflect.DeepEqual(got.Copies, copies) {
		t.Fatal("rule off changed copies or failed to remember readable copies")
	}
	rule.Remember = map[string]settings.Path{"order": path("/items/*/id")}
	got, err = Result(rule, "allowed", Copies{Content: []Block{text(`{"items":[{"id":1},{"id":true},{},{"id":2}]}`)}})
	if err != nil || len(got.Remembered) != 2 {
		t.Fatal("wildcard remember")
	}
}

func TestEscapedArguments(t *testing.T) {
	t.Parallel()
	rule := settings.Rule{
		Seen:  []settings.Seen{{Path: path("/a~1b/~0id"), Kind: "order"}},
		Limit: &settings.Limit{Sum: path("/amounts/0")},
	}
	got, err := Arguments("shop/refund", rule, decoded(t, `{"a/b":{"~id":1},"amounts":[2]}`))
	if err != nil || got.Amount != 2 || got.Seen[0].JSON != "1" {
		t.Fatal("escaped arguments not read")
	}
	for _, pointer := range []string{"/amounts/-1", "/amounts/01", "/amounts/+0", "/amounts/1", "/amounts/18446744073709551616"} {
		rule.Limit.Sum = path(pointer)
		if _, err := Arguments("shop/refund", rule, decoded(t, `{"a/b":{"~id":1},"amounts":[2]}`)); err == nil {
			t.Fatal("invalid index accepted")
		}
	}
}

func TestErrorsContainNoValues(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{`{"owner":"private-record"}`, `{"owner":42}`, `{}`, `not JSON`} {
		_, err := Result(settings.Rule{Owner: path("/owner")}, "private-principal", Copies{Content: []Block{text(raw)}})
		if err == nil || (err.Error() != "owner: foreign" && err.Error() != "owner: missing" && err.Error() != "owner: unreadable") {
			t.Fatal("unexpected operator error")
		}
	}
	_, err := Arguments("shop/refund", settings.Rule{Seen: []settings.Seen{{Path: path("/id"), Kind: "kind"}}}, decoded(t, `{"id":{"private-record":42}}`))
	if err == nil || err.Error() != "seen: unreadable argument" {
		t.Fatal("argument error contains content")
	}
}

func TestDeepResult(t *testing.T) {
	t.Parallel()
	for _, depth := range []int{50, 101} {
		raw := strings.Repeat(`{"a":`, depth) + `{"owner":"allowed"}` + strings.Repeat(`}`, depth)
		pointer := strings.Repeat("/a", depth) + "/owner"
		_, err := Result(settings.Rule{Owner: path(pointer)}, "allowed", Copies{Content: []Block{text(raw)}})
		if (err == nil) != (depth == 50) {
			t.Fatalf("depth %d: %v", depth, err)
		}
	}
}

func TestIdentityCollisions(t *testing.T) {
	t.Parallel()
	keys := map[string]bool{}
	for _, tool := range []string{"a", "a|b", "a/b"} {
		for _, id := range []string{`"b|c"`, `"c"`, `1`, `2`, `"a\"b"`, `"a,b"`, `"a[b]"`, `"a"`, `"b"`} {
			rule := settings.Rule{Limit: &settings.Limit{Sum: path("/n"), Per: path("/id")}}
			got, err := Arguments(tool, rule, decoded(t, `{"id":`+id+`,"n":1}`))
			if err != nil || keys[got.LimitKey] {
				t.Fatal("limit key collision")
			}
			keys[got.LimitKey] = true
			if id == `1` {
				text, err := Arguments(tool, rule, decoded(t, `{"id":"1","n":1}`))
				if err != nil || text.LimitKey != got.LimitKey {
					t.Fatal("number and string have separate limits")
				}
			}
		}
	}
	values := map[Value]bool{}
	for _, kind := range []string{"a", "a_b", "a-b"} {
		for _, id := range []string{`"b_c"`, `"c"`, `1`, `"1"`} {
			got, err := Arguments("tool", settings.Rule{Seen: []settings.Seen{{Path: path("/id"), Kind: kind}}}, decoded(t, `{"id":`+id+`}`))
			if err != nil || values[got.Seen[0]] {
				t.Fatal("seen identity collision")
			}
			values[got.Seen[0]] = true
		}
	}
}

func FuzzResult(f *testing.F) {
	f.Add(`{"items":[{"owner":"allowed"}]}`, `{"items":[]}`, false)
	f.Add(`{"items":[]}`, `{"items":[{"owner":"foreign"}]}`, true)
	f.Add(`{"items":[{}]}`, `not JSON`, false)
	f.Fuzz(func(t *testing.T, first, second string, structured bool) {
		copies := Copies{Content: []Block{text(first), text(second)}}
		if structured {
			value, err := strictjson.Decode([]byte(first))
			if err != nil {
				return
			}
			copies.HasStructured = true
			copies.Structured = value
			copies.Content = copies.Content[1:]
		}
		got, err := Result(settings.Rule{Owner: path("/items/*/owner")}, "allowed", copies)
		if err != nil {
			return
		}
		// Independent checker uses ordinary decoding and explicit traversal.
		check := func(raw []byte) {
			var object map[string]json.RawMessage
			if json.Unmarshal(raw, &object) != nil {
				t.Fatal("nonobject released")
			}
			items, ok := object["items"]
			if !ok || len(items) == 0 || items[0] != '[' {
				t.Fatal("missing array")
			}
			var list []map[string]json.RawMessage
			if json.Unmarshal(items, &list) != nil {
				t.Fatal("invalid list")
			}
			for _, item := range list {
				var owner string
				if json.Unmarshal(item["owner"], &owner) != nil || owner != "allowed" {
					t.Fatal("foreign owner released")
				}
			}
		}
		if got.Copies.HasStructured {
			check(got.Copies.Structured.(json.RawMessage))
		}
		for _, block := range got.Copies.Content {
			if !block.IsText {
				t.Fatal("nontext released")
			}
			check([]byte(block.Text))
		}
	})
}
