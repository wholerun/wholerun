package examples

import (
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestSite(t *testing.T) {
	t.Parallel()
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("cannot read site input")
		}
		return string(data)
	}
	index := read("../site/index.html")
	code := regexp.MustCompile(`(?s)<pre\b[^>]*><code>(.*?)</code></pre>`).FindStringSubmatch(index)
	if len(code) != 2 || html.UnescapeString(code[1]) != read("settings.json") {
		t.Fatal("site settings differ from the example")
	}
	goImport := `<meta name="go-import" content="wholerun.dev git https://github.com/wholerun/wholerun">`
	remote := regexp.MustCompile(`(?i)(?:https?:)?//`)
	resource := regexp.MustCompile(`(?i)(?:\bsrc\s*=\s*["']?([^"'\s>]+)|\bhref\s*=\s*["']([^"']+)["'])`)
	cssResource := regexp.MustCompile(`(?i)(?:@import\s+(?:url\(\s*)?|url\(\s*)["']?([^"'\s;)]+)`)
	for _, name := range []string{"index.html", "404.html", "style.css", "favicon.svg"} {
		body := read(filepath.Join("../site", name))
		lower := strings.ToLower(body)
		if strings.Contains(body, "\u2014") || strings.Contains(lower, "<script") {
			t.Errorf("%s contains forbidden content", name)
		}
		for _, match := range cssResource.FindAllStringSubmatch(body, -1) {
			if remote.MatchString(match[1]) {
				t.Errorf("%s loads remote CSS content", name)
			}
		}
		if !strings.HasSuffix(name, ".html") {
			continue
		}
		if strings.Count(body, goImport) != 1 {
			t.Errorf("%s needs the shared go-import tag", name)
		}
		ids := make(map[string]bool)
		for _, id := range regexp.MustCompile(`\bid="([^"]+)"`).FindAllStringSubmatch(body, -1) {
			ids[html.UnescapeString(id[1])] = true
		}
		for _, match := range resource.FindAllStringSubmatch(body, -1) {
			url := html.UnescapeString(match[2])
			if strings.HasPrefix(url, "#") && !ids[strings.TrimPrefix(url, "#")] {
				t.Errorf("%s has a fragment without a target", name)
			}
			if match[1] != "" && remote.MatchString(match[1]) {
				t.Errorf("%s loads a remote source", name)
			}
		}
		for _, link := range regexp.MustCompile(`(?i)<link\b[^>]*>`).FindAllString(body, -1) {
			for _, match := range resource.FindAllStringSubmatch(link, -1) {
				if remote.MatchString(match[2]) {
					t.Errorf("%s loads a remote linked resource", name)
				}
			}
		}
	}
}
