package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Destination is a webhook. Its URL is a credential: it must never be logged.
type Destination struct {
	Name    string
	url     string
	discord bool
}

// NewDestination validates a webhook URL. Errors never repeat the URL.
func NewDestination(name, raw string, discord bool) (Destination, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return Destination{}, fmt.Errorf("%s must be an https URL", name)
	}
	return Destination{Name: name, url: raw, discord: discord}, nil
}

// Sender posts alerts.
type Sender struct {
	Instance string
	Client   *http.Client
}

// NewSender returns a sender that does not follow redirects.
func NewSender(instance string) *Sender {
	return &Sender{Instance: clean(instance), Client: &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (s *Sender) body(d Destination, a Alert) ([]byte, error) {
	text := fmt.Sprintf("[%s] %s", s.Instance, a.Message)
	if d.discord {
		// Inline code stops Markdown and links; allowed_mentions stops pings
		// coming from attacker-chosen user names.
		return json.Marshal(map[string]any{
			"content":          fmt.Sprintf("🔔 **%s** `%s`", a.Rule, text),
			"allowed_mentions": map[string]any{"parse": []string{}},
		})
	}
	return json.Marshal(map[string]any{
		"event": a.Rule, "instance": s.Instance, "message": a.Message,
		"text": text, "time": time.Now().UTC().Format(time.RFC3339),
	})
}

// Send delivers one alert, waiting once when the service asks to slow down.
func (s *Sender) Send(ctx context.Context, d Destination, a Alert) error {
	payload, err := s.body(d, a)
	if err != nil {
		return errors.New("encode alert")
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(payload))
		if err != nil {
			return errors.New("build webhook request")
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.Client.Do(req)
		if err != nil {
			// The transport error embeds the URL.
			return errors.New("webhook unreachable")
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		if resp.StatusCode != http.StatusTooManyRequests || attempt > 0 {
			return fmt.Errorf("webhook returned status %d", resp.StatusCode)
		}
		wait, err := strconv.ParseFloat(resp.Header.Get("Retry-After"), 64)
		if err != nil || wait <= 0 || wait > 60 {
			wait = 5
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(wait * float64(time.Second))):
		}
	}
}
