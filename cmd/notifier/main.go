// Command notifier sends bastion alerts to Discord or a generic webhook. It runs
// as root next to the audit collector so sessions never see the webhook URLs.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"goBastion/internal/alert"
	"goBastion/internal/config"
)

const queueSize = 100

// report writes to the container output only: writing to the followed log file
// could make alerts feed on themselves.
func report(event string, level int, detail string) {
	now := time.Now().UTC()
	line, _ := json.Marshal(map[string]any{
		"version": "1.1", "level": level, "timestamp": now.Unix(), "time": now.Format(time.RFC3339),
		"short_message": detail, "event_type": event, "_event": event, "_mode": "system",
	})
	fmt.Println(string(line))
}

const maxSecretBytes = 4 << 10

// readSecretFile reads the small regular file an operator names. Symbolic links
// are followed: orchestrators commonly mount secrets through them.
func readSecretFile(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSecretBytes+1))
	if err == nil && len(data) > maxSecretBytes {
		err = errors.New("secret file is too large")
	}
	return data, err
}

func secret(name string) (string, error) {
	value, file := os.Getenv(name), os.Getenv(name+"_FILE")
	if value != "" && file != "" {
		return "", fmt.Errorf("set only one of %s and %s_FILE", name, name)
	}
	if file != "" {
		data, err := readSecretFile(file)
		if err != nil {
			return "", fmt.Errorf("cannot read %s_FILE", name)
		}
		value = string(data)
	}
	return strings.TrimSpace(value), nil
}

func destinations() ([]alert.Destination, error) {
	var result []alert.Destination
	for _, source := range []struct {
		name    string
		discord bool
	}{{"DISCORD_WEBHOOK_URL", true}, {"ALERT_WEBHOOK_URL", false}} {
		raw, err := secret(source.name)
		if err != nil {
			return nil, err
		}
		if raw == "" {
			continue
		}
		d, err := alert.NewDestination(source.name, raw, source.discord)
		if err != nil {
			return nil, err
		}
		result = append(result, d)
	}
	if len(result) == 0 {
		return nil, errors.New("set DISCORD_WEBHOOK_URL or ALERT_WEBHOOK_URL")
	}
	return result, nil
}

func instanceName() string {
	if id := os.Getenv("INSTANCE_ID"); id != "" {
		return id
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "goBastion"
	}
	return host
}

func run(ctx context.Context, test bool) error {
	targets, err := destinations()
	if err != nil {
		return err
	}
	sender := alert.NewSender(instanceName())
	deliver := func(a alert.Alert) error {
		var failures []error
		for _, d := range targets {
			if err := sender.Send(ctx, d, a); err != nil {
				report("alert_delivery_failed", 3, d.Name+": "+err.Error())
				failures = append(failures, err)
			}
		}
		return errors.Join(failures...)
	}
	if test {
		if err := deliver(alert.Alert{Rule: "test", Message: "goBastion alerts are configured"}); err != nil {
			return errors.New("test alert not delivered")
		}
		report("alert_test_sent", 6, "test alert delivered")
		return nil
	}

	rules, err := alert.ParseRules(os.Getenv("ALERT_EVENTS"))
	if err != nil {
		return err
	}
	// Delivery is decoupled from reading so a slow webhook never stalls it.
	queue := make(chan alert.Alert, queueSize)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case a := <-queue:
				_ = deliver(a)
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
			}
		}
	}()
	engine := alert.NewEngine(rules)
	var mu sync.Mutex
	handle := func(line []byte) {
		mu.Lock()
		defer mu.Unlock()
		a, ok := engine.Evaluate(line, time.Now())
		if !ok {
			return
		}
		select {
		case queue <- a:
		default:
			report("alert_dropped", 4, "alert queue is full")
		}
	}
	// The audit log carries application events; the entrypoint feeds sshd
	// authentication outcomes and failed synchronizations separately.
	paths := []string{config.DefaultLogFilePath()}
	for _, name := range []string{"ALERT_FEED", "ALERT_SYNC_FEED"} {
		if path := os.Getenv(name); path != "" {
			paths = append(paths, path)
		}
	}
	var followers sync.WaitGroup
	for _, path := range paths {
		followers.Add(1)
		go func() {
			defer followers.Done()
			alert.Keep(ctx, path, time.Second, func(err error) { report("alert_feed_unavailable", 3, err.Error()) }, handle)
		}()
	}
	report("alerting_started", 6, "alert notifications enabled")
	followers.Wait()
	return nil
}

func main() {
	test := flag.Bool("test", false, "send one test alert and exit")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := run(ctx, *test); err != nil {
		report("alerting_failed", 3, err.Error())
		os.Exit(1)
	}
}
