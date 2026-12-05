//go:build !windows

package web

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rudrankriyam/App-Store-Connect-CLI/internal/cli/shared"
)

func runCodeFile(t *testing.T, d *shared.Deps, stdout interface{ String() string }, args ...string) (string, error) {
	t.Helper()
	cmd := newWebAuthCodeFileCommand(d)
	if err := cmd.Parse(args); err != nil {
		t.Fatal(err)
	}
	err := cmd.Exec(context.Background(), cmd.FlagSet.Args())
	return stdout.String(), err
}

func writeCodeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func fastCodeFilePolling(t *testing.T) {
	t.Helper()
	pollOrig, settleOrig := codeFilePollInterval, codeFileSettleDelay
	codeFilePollInterval, codeFileSettleDelay = 10*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { codeFilePollInterval, codeFileSettleDelay = pollOrig, settleOrig })
	t.Setenv(webTwoFactorCodeRequestedAtEnv, "")
}

func TestCodeFilePrintsDigitsAndRemovesFile(t *testing.T) {
	fastCodeFilePolling(t)
	d, stdout, _ := newWebTestDeps()
	path := filepath.Join(t.TempDir(), "code")

	// The file appears while the command is already waiting.
	go func() {
		time.Sleep(60 * time.Millisecond)
		_ = os.WriteFile(path, []byte(" 123 456\n"), 0o600)
	}()
	out, err := runCodeFile(t, d, stdout, "--path", path, "--timeout", "5s")
	if err != nil {
		t.Fatal(err)
	}
	if out != "123456\n" {
		t.Fatalf("stdout = %q, want only the digits", out)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("code file still exists: %v", err)
	}
}

func TestCodeFileRejectsUnsafeFiles(t *testing.T) {
	fastCodeFilePolling(t)
	dir := t.TempDir()

	open := filepath.Join(dir, "open")
	writeCodeFile(t, open, "123456", 0o644)
	target := filepath.Join(dir, "target")
	writeCodeFile(t, target, "123456", 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, path, want string }{
		{"group or world readable", open, "readable or writable by group or others"},
		{"symlink", link, "symlink"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, stdout, _ := newWebTestDeps()
			out, err := runCodeFile(t, d, stdout, "--path", tc.path, "--timeout", "2s")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if out != "" {
				t.Fatalf("stdout = %q, want empty", out)
			}
			if _, statErr := os.Stat(tc.path); statErr != nil {
				t.Fatalf("an unsafe file must be left alone: %v", statErr)
			}
		})
	}
	if got, _ := os.ReadFile(target); string(got) != "123456" {
		t.Fatal("the symlink target must not be read or removed")
	}
}

func TestCodeFileIgnoresFileOlderThanCodeRequest(t *testing.T) {
	fastCodeFilePolling(t)
	d, stdout, _ := newWebTestDeps()
	path := filepath.Join(t.TempDir(), "code")
	writeCodeFile(t, path, "111111", 0o600)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	t.Setenv(webTwoFactorCodeRequestedAtEnv, time.Now().UTC().Format(time.RFC3339Nano))

	out, err := runCodeFile(t, d, stdout, "--path", path, "--timeout", "150ms")
	if err == nil || !strings.Contains(err.Error(), "no code appeared") {
		t.Fatalf("error = %v, want timeout", err)
	}
	if out != "" {
		t.Fatalf("stdout = %q, want the stale code never printed", out)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatal("a stale file must be left in place for the writer to overwrite")
	}

	// A fresh write after the request is accepted.
	writeCodeFile(t, path, "222222", 0o600)
	out, err = runCodeFile(t, d, stdout, "--path", path, "--timeout", "5s")
	if err != nil || out != "222222\n" {
		t.Fatalf("out = %q, err = %v", out, err)
	}
}

func TestCodeFileWaitsForNonEmptyFile(t *testing.T) {
	fastCodeFilePolling(t)
	d, stdout, _ := newWebTestDeps()
	path := filepath.Join(t.TempDir(), "code")
	writeCodeFile(t, path, "", 0o600)
	go func() {
		time.Sleep(60 * time.Millisecond)
		_ = os.WriteFile(path, []byte("654321"), 0o600)
	}()
	out, err := runCodeFile(t, d, stdout, "--path", path, "--timeout", "5s")
	if err != nil || out != "654321\n" {
		t.Fatalf("out = %q, err = %v", out, err)
	}
}

func TestCodeFileFlagValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"missing path", nil, "--path is required"},
		{"zero timeout", []string{"--path", "x", "--timeout", "0s"}, "--timeout must be a positive duration"},
		{"extra argument", []string{"--path", "x", "now"}, `unexpected argument "now"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, stdout, _ := newWebTestDeps()
			_, err := runCodeFile(t, d, stdout, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestTwoFactorCodeTimeoutEnvSetsCommandBudget(t *testing.T) {
	t.Setenv("SHELL", "/bin/sh")

	t.Run("budget outlasts ASC_TIMEOUT", func(t *testing.T) {
		t.Setenv("ASC_TIMEOUT", "50ms")
		t.Setenv(webTwoFactorCodeTimeoutEnv, "5s")
		code, err := readTwoFactorCodeFromCommand(context.Background(), "sleep 0.2; printf '123456\\n'")
		if err != nil || code != "123456" {
			t.Fatalf("code = %q, err = %v", code, err)
		}
	})
	t.Run("short budget interrupts the command", func(t *testing.T) {
		t.Setenv(webTwoFactorCodeTimeoutEnv, "50ms")
		_, err := readTwoFactorCodeFromCommand(context.Background(), "sleep 2; printf '123456\\n'")
		if err == nil || !strings.Contains(err.Error(), "interrupted") {
			t.Fatalf("error = %v, want interrupted", err)
		}
	})
	t.Run("invalid value is refused before running the command", func(t *testing.T) {
		t.Setenv(webTwoFactorCodeTimeoutEnv, "soon")
		_, err := readTwoFactorCodeFromCommand(context.Background(), "printf '123456\\n'")
		if err == nil || !strings.Contains(err.Error(), webTwoFactorCodeTimeoutEnv+" must be a positive duration") {
			t.Fatalf("error = %v", err)
		}
	})
}
