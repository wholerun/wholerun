// Package settings validates the supported policy before startup.
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"wholerun.dev/internal/strictjson"
)

const MaxBytes = 1 << 20

// Server holds one endpoint and credentials read from the environment (R18a).
type Server struct {
	URL           string `json:"url"`
	TokenEnv      string `json:"token_env,omitempty"`
	Token         string `json:"-"`
	SendPrincipal bool   `json:"send_principal,omitempty"`
}

// Tool maps a configured name to its exposed name.
type Tool struct {
	Server    string
	Name      string
	AgentName string
	Rule      Rule
}

// Settings contains validated startup configuration.
type Settings struct {
	Listen      string
	State       string
	RunLifetime time.Duration
	Servers     map[string]Server
	Tools       map[string]Tool
}

var serverName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var toolName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Load validates the entire policy before startup.
func Load(path string) (*Settings, error) {
	raw, err := read(path)
	if err != nil {
		return nil, err
	}
	s := &Settings{
		Servers: make(map[string]Server),
		Tools:   make(map[string]Tool),
	}
	if err := s.listen(path, raw); err != nil {
		return nil, err
	}
	if err := s.servers(raw.Servers); err != nil {
		return nil, err
	}
	if err := s.tools(raw.Tools); err != nil {
		return nil, err
	}
	return s, nil
}

// rawSettings keeps validation separate from file decoding.
type rawSettings struct {
	Listen      string                                `json:"listen"`
	State       string                                `json:"state"`
	RunLifetime *string                               `json:"run_lifetime"`
	Servers     map[string]map[string]json.RawMessage `json:"servers"`
	Tools       map[string]map[string]json.RawMessage `json:"tools"`
}

func read(path string) (*rawSettings, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("settings: cannot open file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil || len(data) > MaxBytes {
		return nil, errors.New("settings: cannot read file within 1 MiB limit")
	}
	var raw rawSettings
	var fields map[string]json.RawMessage
	decoded, err := strictjson.Decode(data)
	object, ok := decoded.(map[string]any)
	if err != nil || !ok {
		return nil, errors.New("settings: invalid fields or JSON")
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, errors.New("settings: invalid fields or JSON")
	}
	for field, value := range fields {
		var target any
		switch field {
		case "listen":
			target = &raw.Listen
		case "state":
			target = &raw.State
		case "run_lifetime":
			target = &raw.RunLifetime
		case "servers":
			target = &raw.Servers
		case "tools":
			target = &raw.Tools
		default:
			return nil, fmt.Errorf("settings.%s: unknown field", field)
		}
		if object[field] == nil {
			return nil, fmt.Errorf("%s: invalid fields or JSON", field)
		}
		// Dynamic tool, pointer and kind keys are case-sensitive, unlike schema fields.
		if field == "servers" || field == "tools" {
			err = json.Unmarshal(value, target)
		} else {
			err = strictjson.Into(value, target)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: invalid fields or JSON", field)
		}
	}
	return &raw, nil
}

func (s *Settings) listen(path string, raw *rawSettings) error {
	host, port, err := net.SplitHostPort(raw.Listen)
	ip := net.ParseIP(host)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || ip == nil || !ip.IsLoopback() || portErr != nil || n == 0 {
		return errors.New("listen: requires a loopback IP literal and port")
	}
	if raw.State == "" {
		return errors.New("state: directory is required")
	}
	dir := raw.State
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(filepath.Dir(path), dir)
	}
	lifetime := 24 * time.Hour
	if raw.RunLifetime != nil {
		lifetime, err = time.ParseDuration(*raw.RunLifetime)
		if err != nil || lifetime <= 0 || lifetime > 720*time.Hour {
			return errors.New("run_lifetime: requires a positive duration at most 720h")
		}
	}
	s.Listen = raw.Listen
	s.State = dir
	s.RunLifetime = lifetime
	return nil
}

func (s *Settings) servers(servers map[string]map[string]json.RawMessage) error {
	for name, fields := range servers {
		if !serverName.MatchString(name) || strings.Contains(name, "__") {
			return errors.New("servers: invalid name")
		}
		var server Server
		tokenSet := false
		for field, value := range fields {
			var target *string
			switch field {
			case "send_principal":
				if strictjson.Into(value, &server.SendPrincipal) != nil || !server.SendPrincipal {
					return fmt.Errorf("servers.%s.send_principal: only true is accepted; leave it out for false", name)
				}
				continue
			case "url":
				target = &server.URL
			case "token_env":
				target = &server.TokenEnv
				tokenSet = true
			default:
				return fmt.Errorf("servers.%s.%s: unknown field", name, field)
			}
			if strictjson.Into(value, target) != nil {
				return fmt.Errorf("servers.%s.%s: requires a string", name, field)
			}
		}
		if server.SendPrincipal && !tokenSet {
			return fmt.Errorf("servers.%s.send_principal: requires token_env", name)
		}
		u, err := url.Parse(server.URL)
		if err != nil {
			return fmt.Errorf("servers.%s.url: invalid HTTP URL", name)
		}
		if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
			u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
			strings.Contains(server.URL, "#") || u.Opaque != "" {
			return fmt.Errorf("servers.%s.url: invalid HTTP URL", name)
		}
		if tokenSet {
			token, ok := os.LookupEnv(server.TokenEnv)
			if !ok || token == "" || strings.ContainsFunc(token, unicode.IsControl) {
				return fmt.Errorf("servers.%s.token_env: requires a nonempty value without control characters", name)
			}
			if u.Scheme == "http" && !LoopbackHost(u.Hostname()) {
				return fmt.Errorf("servers.%s.url: token requires HTTPS or a loopback host", name)
			}
			server.Token = token
		}
		s.Servers[name] = server
	}
	return nil
}

func (s *Settings) tools(tools map[string]map[string]json.RawMessage) error {
	if len(tools) == 0 {
		return errors.New("tools: at least one tool is required")
	}
	aliases := make(map[string]bool)
	for name, rules := range tools {
		server, tool, ok := strings.Cut(name, "/")
		_, exists := s.Servers[server]
		if !ok || !exists || !toolName.MatchString(tool) {
			return fmt.Errorf("tools.%s: invalid server/tool", name)
		}
		if rules == nil {
			return fmt.Errorf("tools.%s: requires a rule object", name)
		}
		alias := server + "__" + tool
		if len(alias) > 64 || aliases[alias] {
			return fmt.Errorf("tools.%s: exposed name is too long or collides", name)
		}
		aliases[alias] = true
		rule, err := parseRule(name, rules)
		if err != nil {
			return err
		}
		s.Tools[name] = Tool{Server: server, Name: tool, AgentName: alias, Rule: rule}
	}
	remembered := make(map[string]bool)
	for _, tool := range s.Tools {
		for kind := range tool.Rule.Remember {
			remembered[kind] = true
		}
	}
	for name, tool := range s.Tools {
		for _, seen := range tool.Rule.Seen {
			if !remembered[seen.Kind] {
				return fmt.Errorf("tools.%s.seen: kind is not remembered by any tool", name)
			}
		}
	}
	return nil
}

// LoopbackHost accepts only local literals and localhost, without DNS resolution.
func LoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
