package settings

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validSettings = `{"listen":"127.0.0.1:8931","state":"state",` +
	`"servers":{"shop":{"url":"http://127.0.0.1:9000/mcp"}},"tools":{"shop/refund":{}}}`

func loadText(t *testing.T, text string) (*Settings, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestLoad(t *testing.T) {
	t.Parallel()
	cfg, err := loadText(t, validSettings)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RunLifetime != 24*time.Hour || !filepath.IsAbs(cfg.State) ||
		cfg.Tools["shop/refund"].AgentName != "shop__refund" || cfg.Servers["shop"].TokenEnv != "" {
		t.Fatal("unexpected settings")
	}
}

func TestBadSettings(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"syntax": `{`, "null": `null`, "array": `[]`, "unknown": strings.Replace(validSettings, `"listen"`, `"extra"`, 1),
		"duplicate":      strings.Replace(validSettings, `"state":"state"`, `"state":"a","state":"b"`, 1),
		"folded":         strings.Replace(validSettings, `"state":"state"`, `"state":"a","State":"b"`, 1),
		"remote":         strings.Replace(validSettings, "127.0.0.1:8931", "0.0.0.0:8931", 1),
		"hostname":       strings.Replace(validSettings, "127.0.0.1:8931", "localhost:8931", 1),
		"port":           strings.Replace(validSettings, ":8931", ":0", 1),
		"state":          strings.Replace(validSettings, `"state":"state"`, `"state":""`, 1),
		"duration":       strings.Replace(validSettings, `"tools":`, `"run_lifetime":"0s","tools":`, 1),
		"long duration":  strings.Replace(validSettings, `"tools":`, `"run_lifetime":"721h","tools":`, 1),
		"server name":    strings.ReplaceAll(validSettings, "shop", "bad__name"),
		"server missing": strings.Replace(validSettings, "shop/refund", "other/refund", 1),
		"tool name":      strings.Replace(validSettings, "shop/refund", "shop/ref/und", 1),
		"tool long":      strings.Replace(validSettings, "shop/refund", "shop/"+strings.Repeat("a", 60), 1),
		"no tools":       strings.Replace(validSettings, `"shop/refund":{}`, ``, 1),
		"null rules":     strings.Replace(validSettings, `"shop/refund":{}`, `"shop/refund":null`, 1),
		"unknown rule":   strings.Replace(validSettings, `"shop/refund":{}`, `"shop/refund":{"typo":false}`, 1),
		"duplicate server": strings.Replace(validSettings,
			`"url":"http://127.0.0.1:9000/mcp"`,
			`"url":"http://127.0.0.1:9000/mcp","url":"https://example.test"`, 1),
		"unknown server field": strings.Replace(validSettings, `"url":`, `"extra":true,"url":`, 1),
		"oversize":             strings.Repeat(" ", MaxBytes) + validSettings,
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(validSettings), &fields); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"listen", "state", "servers", "tools", "run_lifetime"} {
		saved, exists := fields[field]
		fields[field] = json.RawMessage(`null`)
		b, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		cases["null "+field] = string(b)
		if exists {
			fields[field] = saved
		} else {
			delete(fields, field)
		}
	}
	cases["null duration"] = strings.Replace(validSettings, `"tools":`, `"run_lifetime":null,"tools":`, 1)
	cases["plus port"] = strings.Replace(validSettings, ":8931", ":+8931", 1)
	cases["null token env"] = strings.Replace(validSettings, `"url":`, `"token_env":null,"url":`, 1)
	cases["empty token env"] = strings.Replace(validSettings, `"url":`, `"token_env":"","url":`, 1)
	cases["collision"] = `{"listen":"127.0.0.1:8931","state":"state",` +
		`"servers":{"a":{"url":"http://localhost/mcp"},"a_":{"url":"http://localhost/mcp"}},` +
		`"tools":{"a/__x":{},"a_/_x":{}}}`
	for _, u := range []string{
		"file:///tmp/tool", "http://user:pass@localhost/mcp",
		"http://localhost/mcp?q=1", "http://localhost/mcp?",
		"http://localhost/mcp#x", "http://localhost/mcp#", "http:///mcp",
	} {
		cases[u] = strings.Replace(validSettings, "http://127.0.0.1:9000/mcp", u, 1)
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := loadText(t, data)
			if err == nil {
				t.Fatal("accepted invalid settings")
			}
		})
	}
}

func TestTokenEnvironment(t *testing.T) {
	const key = "WHOLERUN_TEST_UPSTREAM_TOKEN"
	for _, value := range []string{"", "secret\nvalue", "secret\x7fvalue", "credential-value"} {
		t.Setenv(key, value)
		data := strings.Replace(validSettings, `"url":`, `"token_env":"`+key+`","url":`, 1)
		cfg, err := loadText(t, data)
		if value == "credential-value" {
			if err != nil || cfg.Servers["shop"].Token != value {
				t.Fatal("token not loaded")
			}
			data = strings.Replace(data, "http://127.0.0.1:9000/mcp", "http://example.test/mcp", 1)
			_, err = loadText(t, data)
		}
		if err == nil {
			t.Fatal("accepted invalid credential configuration")
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "credential-value") {
			t.Fatal("credential leaked")
		}
	}
	t.Setenv("WHOLERUN_TEST_MISSING_TOKEN", "")
	if err := os.Unsetenv("WHOLERUN_TEST_MISSING_TOKEN"); err != nil {
		t.Fatal(err)
	}
	t.Setenv(key, "credential-value")
	data := strings.Replace(validSettings, `"url":`, `"token_env":"WHOLERUN_TEST_MISSING_TOKEN","url":`, 1)
	if _, err := loadText(t, data); err == nil {
		t.Fatal("missing token accepted")
	}
}

func FuzzLoad(f *testing.F) {
	f.Add(validSettings)
	f.Add(`{"tools":{"shop/refund":{"taints":null}}}`)
	f.Add(`{}`)
	path := filepath.Join(f.TempDir(), "settings.json")
	f.Fuzz(func(t *testing.T, text string) {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		_, _ = Load(path)
	})
}

func TestSendPrincipal(t *testing.T) {
	t.Setenv("TEST_PRINCIPAL_TOKEN", "token")
	for _, value := range []string{`true`, `false`, `null`, `"true"`, `1`, `{}`, `[]`, `"\n"`, `true,"send_principal":true`} {
		text := strings.Replace(validSettings, `"url":`, `"token_env":"TEST_PRINCIPAL_TOKEN","send_principal":`+value+`,"url":`, 1)
		cfg, err := loadText(t, text)
		if (err == nil) != (value == `true`) {
			t.Fatalf("value %s: %v", value, err)
		}
		if err == nil && !cfg.Servers["shop"].SendPrincipal {
			t.Fatal("setting not parsed")
		}
	}
	_, err := loadText(t, strings.Replace(validSettings, `"url":`, `"send_principal":true,"url":`, 1))
	if err == nil || !strings.Contains(err.Error(), "servers.shop.send_principal:") {
		t.Fatal("missing token accepted")
	}
}
