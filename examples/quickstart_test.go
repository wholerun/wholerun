package examples

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

func quickstartScript(readme string) (string, error) {
	_, rest, ok := strings.Cut(readme, "<!-- quickstart -->")
	if !ok {
		return "", errors.New("README: missing <!-- quickstart --> marker")
	}
	section, _, ok := strings.Cut(rest, "<!-- /quickstart -->")
	if !ok {
		return "", errors.New("README: missing <!-- /quickstart --> marker")
	}
	var script strings.Builder
	inside, shell := false, false
	for _, line := range strings.Split(section, "\n") {
		if !inside && strings.HasPrefix(line, "```") {
			inside, shell = true, line == "```sh"
		} else if inside && line == "```" {
			inside, shell = false, false
		} else if shell {
			script.WriteString(line + "\n")
		}
	}
	if inside || script.Len() == 0 {
		return "", errors.New("README: quickstart needs complete ```sh blocks")
	}
	return script.String(), nil
}

func TestQuickstart(t *testing.T) {
	t.Parallel()
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal("cannot read README")
	}
	runQuickstart(t, string(readme))
}

func runQuickstart(t *testing.T, readme string) {
	t.Helper()
	script, err := quickstartScript(readme)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"sh", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is required")
		}
	}
	dir := t.TempDir()
	// Copy only the sources the documented build commands need, never local state.
	for _, path := range []string{"go.mod", "go.sum", "cmd/wholerun", "internal", "examples/shop", "examples/settings.json"} {
		err := fs.WalkDir(os.DirFS(".."), path, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			target := filepath.Join(dir, path)
			if entry.IsDir() {
				return os.MkdirAll(target, 0700)
			}
			data, err := os.ReadFile(filepath.Join("..", path))
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return err
			}
			return os.WriteFile(target, data, 0600)
		})
		if err != nil {
			t.Fatal("cannot copy quickstart sources")
		}
	}
	// Hold both reservations together so they cannot be the same port.
	var listeners []net.Listener
	for range 2 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal("cannot reserve quickstart port")
		}
		defer l.Close()
		listeners = append(listeners, l)
	}
	replace := strings.NewReplacer("127.0.0.1:9000", listeners[0].Addr().String(), "127.0.0.1:8931", listeners[1].Addr().String())
	script = replace.Replace(script)
	// The documented shop command uses its default address; pass the test port.
	script = regexp.MustCompile(`(\./(?:bin/)?shop)([ \t]*(?:&|>|\n))`).ReplaceAllString(script, "${1} -addr "+listeners[0].Addr().String()+"${2}")
	settingsPath := filepath.Join(dir, "examples/settings.json")
	data, err := os.ReadFile(settingsPath)
	if err != nil || os.WriteFile(settingsPath, []byte(replace.Replace(string(data))), 0600) != nil {
		t.Fatal("cannot prepare quickstart settings")
	}
	for _, l := range listeners {
		if l.Close() != nil {
			t.Fatal("cannot release quickstart port")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-eu")
	cmd.Dir, cmd.Stdin = dir, strings.NewReader(script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// The shell trap reaps normal children; the process group covers failures
	// and a hung script, including grandchildren left by a build wrapper.
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal("cannot start quickstart shell")
	}
	defer syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if err := cmd.Wait(); err != nil {
		// The start key is made up for this run and is worthless afterwards.
		t.Fatalf("quickstart script failed: %v\n%s", err, output.String())
	}
	if err := quickstartOutcomes(output.String()); err != nil {
		t.Fatal(err)
	}
	// The site shows these replies as real, so they must be.
	site, err := os.ReadFile("../site/index.html")
	if err != nil {
		t.Fatal("cannot read the site")
	}
	replies := regexp.MustCompile(`<dd><code>(.*?)</code></dd>`).FindAllSubmatch(site, -1)
	if len(replies) != 4 {
		t.Fatalf("the site shows %d replies, not 4", len(replies))
	}
	for _, reply := range replies {
		if !bytes.Contains(output.Bytes(), reply[1]) {
			t.Errorf("the site shows a reply that the quickstart did not give: %s", reply[1])
		}
	}
}

type toolResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Structured json.RawMessage `json:"structuredContent"`
	IsError    bool            `json:"isError"`
}

func quickstartOutcomes(output string) error {
	var results []toolResult
	for rest := output; ; {
		start := strings.IndexByte(rest, '{')
		if start < 0 {
			break
		}
		rest = rest[start:]
		decoder := json.NewDecoder(strings.NewReader(rest))
		var envelope struct {
			Version string          `json:"jsonrpc"`
			Result  json.RawMessage `json:"result"`
		}
		if decoder.Decode(&envelope) != nil {
			rest = rest[1:]
			continue
		}
		rest = rest[decoder.InputOffset():]
		var result toolResult
		if envelope.Version == "2.0" && json.Unmarshal(envelope.Result, &result) == nil && result.Content != nil {
			results = append(results, result)
		}
	}
	if len(results) < 5 {
		return errors.New("quickstart: expected five real MCP tool responses")
	}
	text := func(r toolResult) string {
		var s strings.Builder
		for _, c := range r.Content {
			s.WriteString(c.Text)
		}
		return s.String()
	}
	if !results[0].IsError || text(results[0]) != "No record available." || len(results[0].Structured) != 0 {
		return errors.New("quickstart: first lookup must withhold the record")
	}
	var record struct {
		ID       string `json:"order_id"`
		Customer string `json:"customer_id"`
	}
	raw := results[1].Structured
	if len(raw) == 0 {
		raw = []byte(text(results[1]))
	}
	if results[1].IsError || json.Unmarshal(raw, &record) != nil || record.ID != "1001" || record.Customer != "alice" {
		return errors.New("quickstart: second lookup must return the permitted order")
	}
	if results[2].IsError || !results[3].IsError || !strings.Contains(strings.ToLower(text(results[3])), "limit") || results[4].IsError {
		return errors.New("quickstart: expected allowed, refused, allowed refunds")
	}
	lines := regexp.MustCompile(`(?m)^refunded [^\r\n]*`).FindAllString(output, -1)
	if len(lines) != 2 || strings.TrimSpace(lines[0]) != "refunded 1001: 9000 cents (total 9000)" || strings.TrimSpace(lines[1]) != "refunded 1001: 1000 cents (total 10000)" {
		return errors.New("quickstart: shop must receive exactly two refunds totaling 10000")
	}
	return nil
}

func TestQuickstartBlocks(t *testing.T) {
	t.Parallel()
	for _, input := range []string{"", "<!-- quickstart -->", "<!-- quickstart -->\n```sh\necho test\n<!-- /quickstart -->"} {
		if _, err := quickstartScript(input); err == nil {
			t.Fatal("incomplete quickstart accepted")
		}
	}
	script, err := quickstartScript("```sh\nignored\n```\n<!-- quickstart -->\n```sh\nfirst\n```\n```json\nignored\n```\n```sh\nsecond\n```\n<!-- /quickstart -->")
	if err != nil || script != "first\nsecond\n" {
		t.Fatal("shell blocks not joined in order")
	}
}

func TestQuickstartOutcomes(t *testing.T) {
	t.Parallel()
	response := func(content string, failed bool) string {
		data, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{
			"content": []map[string]string{{"type": "text", "text": content}}, "isError": failed,
		}})
		if err != nil {
			t.Fatal("cannot encode test response")
		}
		return string(data) + "\n"
	}
	good := response("No record available.", true) +
		response(`{"order_id":"1001","customer_id":"alice"}`, false) +
		response("ok", false) + response("Refused: the limit for this run would be exceeded.", true) +
		response("ok", false) +
		"refunded 1001: 9000 cents (total 9000)\nrefunded 1001: 1000 cents (total 10000)\n"
	if quickstartOutcomes(good) != nil {
		t.Fatal("valid responses rejected")
	}
	for _, bad := range []string{
		"No record available.\n1001\n9000\n1000\n10000\n",
		strings.Replace(good, `\"customer_id\":\"alice\"`, `\"customer_id\":\"other\"`, 1),
		strings.Replace(good, `"isError":true`, `"isError":false`, 1),
		strings.Replace(good, "(total 10000)", "(total 19000)", 1),
		good + "refunded 1001: 9000 cents (total 19000)\n",
	} {
		if quickstartOutcomes(bad) == nil {
			t.Fatal("incorrect quickstart outcome accepted")
		}
	}
}
