package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFullFlags(t *testing.T) {
	if code := upCommand([]string{"--full", "-storage", "jsonl"}); code != 2 {
		t.Fatalf("conflicting flags returned %d", code)
	}
	if code := upCommand([]string{"--help"}); code != 0 {
		t.Fatalf("up help returned %d", code)
	}
	if code := downCommand([]string{"--help"}); code != 0 {
		t.Fatalf("down help returned %d", code)
	}
}

func TestLocalComposeEndpoint(t *testing.T) {
	for _, tc := range []struct {
		endpoint, user string
		want           bool
	}{
		{"", "", true}, {"http://127.0.0.1:8123/", "default", true}, {"http://localhost:8123", "", true}, {"http://remote:8123", "default", false}, {"http://localhost:9000", "default", false}, {"http://localhost:8123", "other", false}, {"http://localhost:8123/path", "default", false},
	} {
		if got := localComposeEndpoint(tc.endpoint, tc.user); got != tc.want {
			t.Errorf("endpoint %q user %q: %v want %v", tc.endpoint, tc.user, got, tc.want)
		}
	}
}

func TestWaitForClickHouse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	calls := 0
	if err := waitForClickHouse(ctx, time.Millisecond, func() bool { calls++; return calls == 3 }); err != nil || calls != 3 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	if err := waitForClickHouse(ctx, time.Millisecond, func() bool { return false }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected timeout, got %v", err)
	}
}

func TestWebUsesJSONL(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{nil, false}, {[]string{"-storage", "jsonl"}, true}, {[]string{"--storage=jsonl"}, true}, {[]string{"-storage=jsonl", "-storage", "clickhouse"}, false},
	} {
		if got := webUsesJSONL(tc.args); got != tc.want {
			t.Errorf("%v: %v want %v", tc.args, got, tc.want)
		}
	}
}

func fullTestRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(old); err != nil {
			t.Error(err)
		}
	})
	for _, d := range []string{"data", "deployments/clickhouse", "bin"} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{fullComposeFile, localCredentials} {
		if err := os.WriteFile(f, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CH_URL", "")
	t.Setenv("CH_USER", "")
	t.Setenv("CH_PASSWORD", "test-password")
	t.Setenv("PATH", filepath.Join(root, "bin")+":"+os.Getenv("PATH"))
	return root
}

func TestFullComposeLifecycle(t *testing.T) {
	root := fullTestRoot(t)
	script := `#!/bin/sh
printf '%s\n' "$*" >> docker.calls
case "$*" in
  *'--project-name clickhouse '*' ps -a -q clickhouse') echo existing-container ;;
esac
`
	if err := os.WriteFile(filepath.Join(root, "bin/docker"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if err := ensureFullClickHouseWithProbe(func() bool { calls++; return calls > 1 }); err != nil {
		t.Fatal(err)
	}
	if project, err := readFullComposeProject(); err != nil || project != "clickhouse" {
		t.Fatalf("project=%q err=%v", project, err)
	}
	if err := ensureFullClickHouseWithProbe(func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if err := stopFullClickHouse(); err != nil {
		t.Fatal(err)
	}
	if err := stopFullClickHouse(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fullComposeState); !os.IsNotExist(err) {
		t.Fatalf("state not removed: %v", err)
	}
	b, err := os.ReadFile("docker.calls")
	if err != nil {
		t.Fatal(err)
	}
	log := string(b)
	if strings.Count(log, "up -d clickhouse") != 1 || strings.Count(log, "stop clickhouse") != 1 || strings.Contains(log, "down") || strings.Contains(log, "-v") {
		t.Fatalf("unexpected Compose calls:\n%s", log)
	}
}

func TestFullReuseExternalAndRejectUnavailable(t *testing.T) {
	fullTestRoot(t)
	t.Setenv("CH_URL", "http://external:8123")
	if err := ensureFullClickHouseWithProbe(func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if project, err := readFullComposeProject(); err != nil || project != "" {
		t.Fatalf("external project recorded: %q %v", project, err)
	}
	if err := stopFullClickHouse(); err != nil {
		t.Fatal(err)
	}
	if err := ensureFullClickHouseWithProbe(func() bool { return false }); err == nil {
		t.Fatal("unavailable external DB must not start local Compose")
	}
}
