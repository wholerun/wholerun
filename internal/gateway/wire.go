package gateway

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"

	"wholerun.dev/internal/strictjson"
)

var (
	errUnreadableResponse = errors.New("unreadable response")
	errUnmatchedResponse  = errors.New("unmatched response")
	errToolResponse       = errors.New("tool response failed")
	errResponseTooLarge   = errors.New("response too large")
)

// wireResult keeps the strict copy before SDK decoding can collapse duplicate keys.
// Number literals also survive SDK compatibility modes and subsequent forwarding.
// A session sends at most one tools/call, so its capture cannot cross call boundaries.
type wireResult struct {
	mu     sync.Mutex
	result map[string]any
}

func callID(r *http.Request) string {
	if r.Method != http.MethodPost || r.Body == nil {
		return ""
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return ""
	}
	r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	var message struct {
		Method string          `json:"method"`
		ID     json.RawMessage `json:"id"`
	}
	if json.Unmarshal(body, &message) != nil || message.Method != "tools/call" {
		return ""
	}
	return string(message.ID)
}

func (w *wireResult) message(data []byte, id string) (bool, error) {
	value, err := strictjson.Decode(data)
	message, ok := value.(map[string]any)
	if err != nil || !ok || message["jsonrpc"] != "2.0" {
		return false, errUnreadableResponse
	}
	responseID, present := message["id"]
	if !present {
		if _, notification := message["method"].(string); notification {
			return false, nil
		}
		return false, errUnmatchedResponse
	}
	encoded, err := strictjson.Encode(responseID)
	if err != nil || string(encoded) != id {
		return false, errUnmatchedResponse
	}
	result, ok := message["result"].(map[string]any)
	if !ok || message["error"] != nil {
		return false, errToolResponse
	}
	w.mu.Lock()
	w.result = result
	w.mu.Unlock()
	return true, nil
}

func (w *wireResult) structured() (any, bool, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	value, present := w.result["structuredContent"]
	return value, present, w.result != nil
}

func (w *wireResult) capture(response *http.Response, id string) error {
	media, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if media != "text/event-stream" {
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		response.Body = io.NopCloser(bytes.NewReader(body))
		if err != nil {
			return err
		}
		matched, err := w.message(body, id)
		if err != nil {
			return err
		}
		if !matched {
			return errUnmatchedResponse
		}
		return nil
	}
	// Stop at the matching SSE event, without waiting for the server to close its stream.
	// Replay the prefix and any buffered bytes so the SDK retains transport ownership.
	reader := bufio.NewReader(response.Body)
	var prefix bytes.Buffer
	var data []string
	for {
		line, err := reader.ReadString('\n')
		prefix.WriteString(line)
		trimmed := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if strings.HasPrefix(trimmed, "data:") {
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(trimmed, "data:"), " "))
		}
		if trimmed == "" && len(data) != 0 {
			matched, parseErr := w.message([]byte(strings.Join(data, "\n")), id)
			if parseErr != nil {
				return parseErr
			}
			if matched {
				response.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(prefix.Bytes()), reader), closer: response.Body}
				return nil
			}
			data = nil
		}
		if err != nil {
			if errors.Is(err, errResponseTooLarge) {
				return err
			}
			return errUnreadableResponse
		}
	}
}

type replayBody struct {
	io.Reader
	closer io.Closer
}

func (b *replayBody) Close() error { return b.closer.Close() }
