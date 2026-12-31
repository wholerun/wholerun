package settings

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func withRules(rules string) string {
	return strings.Replace(validSettings, `"shop/refund":{}`, `"shop/refund":`+rules, 1)
}

func TestRules(t *testing.T) {
	t.Parallel()
	cases := []struct{ rules, message string }{
		{`{"owner":"/items/*/owner"}`, ""},
		{`{"remember":{"order":"/items/*/id"}}`, ""},
		{`{"remember":{"order":"/id"},"seen":{"/id":"order"}}`, ""},
		{`{"limit":{"sum":"/amount","max":9007199254740991}}`, ""},
		{`{"remember":{"order":"/id"},"seen":{"/a~1b":"order"},"limit":{"sum":"/amount","per":"/a~1b","max":1}}`, ""},
		{`{"taints":true}`, ""}, {`{"untainted_only":true}`, ""},
		{`{"taints":true,"untainted_only":true}`, "taints"},
		{`{"taints":false}`, "taints"}, {`{"untainted_only":false}`, "untainted_only"},
		{`{"taints":{}}`, "taints"}, {`{"untainted_only":null}`, "untainted_only"},
		{`{"owner":true}`, "owner"}, {`{"owner":""}`, "owner"},
		{`{"owner":"id"}`, "owner"}, {`{"owner":"/~2"}`, "owner"},
		{`{"remember":{}}`, "remember"}, {`{"remember":null}`, "remember"},
		{`{"remember":{"order":5}}`, "remember"}, {`{"remember":{"bad kind":"/id"}}`, "remember"},
		{`{"seen":{}}`, "seen"}, {`{"seen":null}`, "seen"},
		{`{"seen":{"/id":5}}`, "seen"}, {`{"seen":{"/id":"bad.kind"}}`, "seen"},
		{`{"seen":{"/id":"order"}}`, "seen"}, {`{"seen":{"/items/*":"order"}}`, "seen"},
		{`{"limit":{"sum":"/amount","per":"/id","max":1}}`, "limit.per"},
		{`{"remember":{"order":"/id"},"seen":{"/ID":"order"},"limit":{"sum":"/amount","per":"/id","max":1}}`, "limit.per"},
		{`{"limit":{}}`, "limit"}, {`{"limit":null}`, "limit"},
		{`{"limit":{"sum":"/amount","max":1,"extra":1}}`, "limit"},
		{`{"limit":{"Sum":"/amount","max":1}}`, "limit"},
		{`{"limit":{"sum":"/*","max":1}}`, "limit"},
		{`{"Owner":"/id"}`, "Owner"}, {`{"extra":true}`, "extra"},
	}
	for _, value := range []string{`0`, `-1`, `1.0`, `1e2`, `9007199254740992`, `"1"`, `null`, `true`, `{}`} {
		cases = append(cases, struct{ rules, message string }{`{"limit":{"sum":"/amount","max":` + value + `}}`, "limit"})
	}
	for _, tc := range cases {
		t.Run(tc.rules, func(t *testing.T) {
			t.Parallel()
			cfg, err := loadText(t, withRules(tc.rules))
			if tc.message == "" {
				if err != nil {
					t.Fatal(err)
				}
				if reflect.DeepEqual(cfg.Tools["shop/refund"].Rule, Rule{}) {
					t.Fatal("empty rule")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "shop/refund."+tc.message) {
				t.Fatalf("wanted tool and rule in error, got %v", err)
			}
			if strings.Contains(tc.rules, "false") && !strings.Contains(err.Error(), "leave it out") {
				t.Fatal("missing omission advice")
			}
		})
	}
}

func TestPaths(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw    string
		result bool
		want   Path
	}{
		{"/", false, Path{""}}, {"/a~1b/~0/~01", false, Path{"a/b", "~", "~1"}},
		{"/items/*/id", true, Path{"items", "*", "id"}}, {"/a*b", false, Path{"a*b"}},
	} {
		got, err := ParsePath(tc.raw, tc.result)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("path %q: %v %v", tc.raw, got, err)
		}
	}
	for _, raw := range []string{"", "id", "/~", "/~2", "/~00~", "/*"} {
		if _, err := ParsePath(raw, false); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func TestCaseDistinctPathsAndKinds(t *testing.T) {
	t.Parallel()
	cfg, err := loadText(t, withRules(`{"remember":{"order":"/id","Order":"/ID"},"seen":{"/id":"order","/ID":"Order"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tools["shop/refund"].Rule.Seen) != 2 || len(cfg.Tools["shop/refund"].Rule.Remember) != 2 {
		t.Fatal("case-distinct keys merged")
	}
	if _, err := loadText(t, withRules(`{"remember":{"order":"/id"},"seen":{"/id":"Order"}}`)); err == nil {
		t.Fatal("case-distinct kinds matched")
	}
}

func TestPRDExample(t *testing.T) {
	t.Parallel()
	data := `{"listen":"127.0.0.1:8931","state":"state","servers":{"shop":{"url":"http://127.0.0.1:9000/mcp"}},"tools":{
 "shop/lookup_order":{"owner":"/customer_id","remember":{"order":"/order_id"}},
 "shop/refund_order":{"seen":{"/order_id":"order"},"limit":{"sum":"/amount_cents","per":"/order_id","max":10000}},
 "shop/read_page":{"taints":true},"shop/send_email":{"untainted_only":true}}}`
	cfg, err := loadText(t, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tools) != 4 || cfg.Tools["shop/refund_order"].Rule.Limit.Max != 10000 {
		t.Fatal("example not loaded")
	}
}

func TestKindBoundaries(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"a", "A0_-", strings.Repeat("a", 64), "", strings.Repeat("a", 65), "a.b", "a/b"} {
		_, err := loadText(t, withRules(`{"remember":{"`+kind+`":"/id"}}`))
		if (err == nil) != kindName.MatchString(kind) {
			t.Fatal("kind boundary")
		}
	}
}

func TestRuleTypes(t *testing.T) {
	t.Parallel()
	for _, rule := range []string{"owner", "remember", "seen", "limit", "taints", "untainted_only"} {
		for _, value := range []string{`null`, `[]`, `1`, `"value"`, `false`} {
			t.Run(rule+value, func(t *testing.T) {
				t.Parallel()
				_, err := loadText(t, withRules(fmt.Sprintf(`{%q:%s}`, rule, value)))
				if err == nil || !strings.Contains(err.Error(), "shop/refund."+rule) {
					t.Fatalf("missing tool and rule: %v", err)
				}
			})
		}
	}
}

func TestOwnerRefusal(t *testing.T) {
	for _, value := range []string{`"Available."`, `"é"`, fmt.Sprintf("%q", strings.Repeat("é", 250)), `""`, `" "`, `"\u0085"`, `"\u2003"`, `"\n"`, `false`, `null`, `1`, `{}`, fmt.Sprintf("%q", strings.Repeat("x", 501)), `"\ud800"`, "\"\xff\""} {
		good := value == `"Available."` || value == `"é"` || value == fmt.Sprintf("%q", strings.Repeat("é", 250))
		cfg, err := loadText(t, withRules(`{"owner":"/owner","owner_refusal":`+value+`}`))
		if (err == nil) != good {
			t.Fatalf("value %q: %v", value, err)
		}
		if good && cfg.Tools["shop/refund"].Rule.OwnerRefusal == "" {
			t.Fatal("text not parsed")
		}
	}
	for _, rule := range []string{`{"owner_refusal":"private-refusal"}`, `{"owner":"/owner","owner_refusal":"a","owner_refusal":"b"}`} {
		_, err := loadText(t, withRules(rule))
		if err == nil || strings.Contains(err.Error(), "private-refusal") {
			t.Fatal("invalid refusal accepted or disclosed")
		}
	}
}
