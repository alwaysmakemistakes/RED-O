package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Both names were used by earlier RED-O documentation / the lab installer.
// Reuse an existing container instead of silently creating a fresh database.
const fullComposeState = "data/full-clickhouse-project"
const fullComposeFile = "deployments/clickhouse/compose.yaml"

func validComposeProject(project string) bool {
	return project == "redo-lab" || project == "clickhouse"
}

func readFullComposeProject() (string, error) {
	b, err := os.ReadFile(fullComposeState)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	project := strings.TrimSpace(string(b))
	if !validComposeProject(project) {
		return "", fmt.Errorf("invalid managed ClickHouse project in %s", fullComposeState)
	}
	return project, nil
}

func composeCommand(ctx context.Context, project string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, "docker", append([]string{"compose", "--project-name", project, "--env-file", localCredentials, "-f", fullComposeFile}, args...)...)
}

func composeProject(ctx context.Context) (string, error) {
	project, err := readFullComposeProject()
	if err != nil || project != "" {
		return project, err
	}
	found := ""
	for _, name := range []string{"redo-lab", "clickhouse"} {
		cmd := composeCommand(ctx, name, "ps", "-a", "-q", "clickhouse")
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("Docker Compose unavailable or cannot access Docker: %w", err)
		}
		// A previous `compose down` removes containers but retains volumes.
		// Detect those volumes too, so the next full startup keeps the history.
		volumeCmd := exec.CommandContext(ctx, "docker", "volume", "ls", "-q", "--filter", "label=com.docker.compose.project="+name, "--filter", "label=com.docker.compose.volume=clickhouse_data")
		volumeCmd.Stderr = os.Stderr
		volumes, err := volumeCmd.Output()
		if err != nil {
			return "", fmt.Errorf("cannot inspect existing ClickHouse volumes: %w", err)
		}
		if strings.TrimSpace(string(out)) != "" || strings.TrimSpace(string(volumes)) != "" {
			if found != "" {
				return "", errors.New("both redo-lab and clickhouse Compose projects exist; start the intended database manually before red-o up --full")
			}
			found = name
		}
	}
	if found == "" {
		found = "redo-lab"
	}
	return found, nil
}

func localComposeEndpoint(endpoint, user string) bool {
	if endpoint == "" {
		endpoint = "http://127.0.0.1:8123"
	}
	u, err := url.Parse(endpoint)
	return err == nil && u.Scheme == "http" && (u.Host == "127.0.0.1:8123" || u.Host == "localhost:8123") && (u.Path == "" || u.Path == "/") && u.User == nil && u.RawQuery == "" && u.Fragment == "" && (user == "" || user == "default")
}

func waitForClickHouse(ctx context.Context, interval time.Duration, probe func() bool) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if probe() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

func ensureFullClickHouse() error {
	return ensureFullClickHouseWithProbe(hasClickHouse)
}

func ensureFullClickHouseWithProbe(probe func() bool) error {
	// The child processes and Compose must use exactly the same credentials.
	if os.Getenv("CH_PASSWORD") == "" {
		if err := os.Setenv("CH_PASSWORD", defaultCHPassword); err != nil {
			return err
		}
	}
	if probe() {
		fmt.Println("ClickHouse already available; reusing existing database")
		return nil
	}
	if !localComposeEndpoint(os.Getenv("CH_URL"), os.Getenv("CH_USER")) {
		return errors.New("configured ClickHouse is unavailable; local Compose only supports http://127.0.0.1:8123 with user default (check CH_URL, CH_USER and CH_PASSWORD)")
	}
	if _, err := os.Stat(fullComposeFile); err != nil {
		return fmt.Errorf("ClickHouse Compose file: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	project, err := composeProject(ctx)
	if err != nil {
		return err
	}
	// Record ownership before invoking Compose so a partial startup can be
	// cleaned up with down --full. Never mark a database merely reused above.
	if err := os.WriteFile(fullComposeState, []byte(project+"\n"), 0600); err != nil {
		return err
	}
	fmt.Printf("Starting ClickHouse (Docker Compose project %s)...\n", project)
	cmd := composeCommand(ctx, project, "up", "-d", "clickhouse")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ClickHouse Compose startup failed: %w", err)
	}
	fmt.Println("Waiting for authenticated ClickHouse SQL response...")
	readyCtx, readyCancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer readyCancel()
	if err := waitForClickHouse(readyCtx, time.Second, probe); err != nil {
		return fmt.Errorf("ClickHouse not ready: %w; check CH_PASSWORD and docker compose -p %s -f %s logs clickhouse", err, project, fullComposeFile)
	}
	fmt.Println("ClickHouse ready")
	return nil
}

func stopFullClickHouse() error {
	project, err := readFullComposeProject()
	if err != nil {
		return err
	}
	if project == "" {
		fmt.Println("No CLI-managed ClickHouse; leaving existing database untouched")
		return nil
	}
	if err := loadLocalSettings(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := composeCommand(ctx, project, "stop", "clickhouse")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ClickHouse stop failed: %w", err)
	}
	if err := os.Remove(fullComposeState); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Println("ClickHouse stopped; database volume preserved")
	return nil
}

// A Web launched by ordinary up may still use JSONL after ClickHouse starts.
// Inspect the managed child arguments; the last occurrence wins (Go flags).
func webUsesJSONL(args []string) bool {
	storage := "clickhouse"
	for i := 0; i < len(args); i++ {
		arg := strings.TrimPrefix(strings.TrimPrefix(args[i], "-"), "-")
		if arg == "storage" && i+1 < len(args) {
			i++
			storage = args[i]
		} else if strings.HasPrefix(arg, "storage=") {
			storage = strings.TrimPrefix(arg, "storage=")
		}
	}
	return storage == "jsonl"
}

func switchFullWebStorage() error {
	pid, err := readWebPID()
	if err != nil || !isWebChild(pid) {
		return nil
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return err
	}
	args := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	if len(args) >= 2 && webUsesJSONL(args[2:]) {
		fmt.Println("Restarting Web to switch from JSONL to ClickHouse")
		return stopWeb()
	}
	return nil
}
