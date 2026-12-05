package web

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/peterbourgon/ff/v3/ffcli"

	"github.com/rudrankriyam/App-Store-Connect-CLI/internal/cli/shared"
)

const (
	// codeFileTimeoutMargin keeps the default wait below the login's code
	// command budget so this command reports its own, clearer timeout.
	codeFileTimeoutMargin = 5 * time.Second
	codeFileMaxBytes      = 1024
)

var (
	codeFilePollInterval = 250 * time.Millisecond
	// codeFileSettleDelay is how long the content must stay unchanged before it
	// counts as fully written.
	codeFileSettleDelay = 150 * time.Millisecond
)

// newWebAuthCodeFileCommand waits for a 2FA code to be written to a private
// file, so an agent can hand over a code it got from a person.
func newWebAuthCodeFileCommand(d *shared.Deps) *ffcli.Command {
	fs := d.NewFlagSet("web auth code-file", flag.ExitOnError)

	path := fs.String("path", "", "File the 2FA code is written to (created by the agent or person, readable only by you)")
	timeout := fs.Duration("timeout", 0, "How long to wait for the file (default: the login's 2FA code command budget minus 5s)")

	return &ffcli.Command{
		Name:       "code-file",
		ShortUsage: "asc web auth code-file --path FILE [--timeout DURATION]",
		ShortHelp:  "Read a 2FA code from a file written by an agent or person.",
		LongHelp: `WEB SESSION WORKFLOWS

Wait for FILE to exist and hold a code, print the code's digits, and remove
FILE, so it can serve as the 2FA code command for "asc web auth login" when an
agent has to ask a person for the code.

Output contract:
  - stdout contains ONLY the code's digits followed by a newline. This
    plain-text output is intentional: it matches the --two-factor-code-command
    contract, so --output is not supported.
  - the code is never written to stderr or logs.

Safety:
  - FILE must be a regular file, not a symlink, owned by the current user and
    not readable or writable by group or others (chmod 600).
  - when "asc web auth login" runs this command, a FILE last written before asc
    requested the code (ASC_WEB_2FA_CODE_REQUESTED_AT) is ignored, so a code
    from an earlier attempt is never reused.
  - FILE is removed as soon as the code is read.

Time budget:
  The login stops its 2FA code command after 60s. Raise that budget with
  ASC_WEB_2FA_CODE_TIMEOUT (a Go duration such as 15m); --timeout defaults to
  that budget minus 5s.

Example (the agent writes the code a person gave it into the file):
  ASC_WEB_2FA_CODE_TIMEOUT=15m asc web auth login --apple-id "user@example.com" --two-factor-code-command "asc web auth code-file --path ~/.asc/2fa-code"
  (umask 077; printf '%s' "123456" > ~/.asc/2fa-code)`,
		FlagSet:   fs,
		UsageFunc: d.DefaultUsageFunc,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) > 0 {
				return d.UsageErrorf("unexpected argument %q", args[0])
			}
			if strings.TrimSpace(*path) == "" {
				return d.UsageError("--path is required")
			}
			if flagProvided(fs, "timeout") && *timeout <= 0 {
				return d.UsageError("--timeout must be a positive duration")
			}
			budget, err := webTwoFactorCodeBudget()
			if err != nil {
				return d.UsageError(err.Error())
			}
			wait := *timeout
			if wait == 0 {
				wait = max(budget-codeFileTimeoutMargin, time.Second)
			}

			resolved, err := resolveCodeFilePath(d, *path)
			if err != nil {
				return fmt.Errorf("web auth code-file: %w", err)
			}
			notBefore := time.Time{}
			if raw := strings.TrimSpace(os.Getenv(webTwoFactorCodeRequestedAtEnv)); raw != "" {
				notBefore, err = time.Parse(time.RFC3339Nano, raw)
				if err != nil {
					return fmt.Errorf("web auth code-file: %s must be an RFC 3339 timestamp", webTwoFactorCodeRequestedAtEnv)
				}
			}
			code, err := waitForCodeFile(ctx, d, resolved, notBefore, wait)
			if err != nil {
				return fmt.Errorf("web auth code-file: %w", err)
			}
			_, _ = fmt.Fprintln(d.IO.Out, code)
			return nil
		},
	}
}

func resolveCodeFilePath(d *shared.Deps, raw string) (string, error) {
	path := strings.TrimSpace(raw)
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory for --path: %w", err)
		}
		path = filepath.Join(home, strings.TrimPrefix(path, "~"))
	}
	abs, err := d.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve code file path %q: %w", path, err)
	}
	return abs, nil
}

// waitForCodeFile polls until path holds a code written at or after notBefore,
// then removes the file and returns the code's digits. A missing, empty, or
// stale file keeps the wait going; an unsafe file fails at once, without ever
// reading it.
func waitForCodeFile(ctx context.Context, d *shared.Deps, path string, notBefore time.Time, timeout time.Duration) (string, error) {
	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	timeoutErr := fmt.Errorf("no code appeared in %s within %s; write the code to that file (chmod 600) while the login is waiting", path, timeout)

	for {
		code, ready, err := readCodeFileOnce(pollCtx, d, path, notBefore)
		if err != nil {
			return "", err
		}
		if ready {
			return code, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-pollCtx.Done():
			return "", timeoutErr
		case <-d.After(codeFilePollInterval):
		}
	}
}

func readCodeFileOnce(ctx context.Context, d *shared.Deps, path string, notBefore time.Time) (string, bool, error) {
	first, info, err := readCodeFileContent(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if len(bytes.TrimSpace(first)) == 0 || info.ModTime().Before(notBefore) {
		return "", false, nil
	}
	// The writer may still be mid-write: accept the content only once it stops
	// changing, so a half-written code is never submitted to Apple.
	select {
	case <-ctx.Done():
		return "", false, nil
	case <-d.After(codeFileSettleDelay):
	}
	second, _, err := readCodeFileContent(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !bytes.Equal(first, second) {
		return "", false, nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", false, fmt.Errorf("remove code file %s after reading it: %w", path, err)
	}
	code := digitsOnly(second)
	if code == "" {
		return "", false, fmt.Errorf("code file %s held no digits; it was removed", path)
	}
	return code, true, nil
}

// readCodeFileContent opens path without following symlinks, refuses a file
// that others could read or have written, and returns its content.
func readCodeFileContent(path string) ([]byte, os.FileInfo, error) {
	file, err := openCodeFileNoFollow(path)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("inspect code file %s: %w", path, err)
	}
	if err := checkCodeFileInfo(path, info); err != nil {
		return nil, nil, err
	}
	content, err := io.ReadAll(io.LimitReader(file, codeFileMaxBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read code file %s: %w", path, err)
	}
	if len(content) > codeFileMaxBytes {
		return nil, nil, fmt.Errorf("code file %s is larger than %d bytes; it does not hold a 2FA code", path, codeFileMaxBytes)
	}
	return content, info, nil
}

func digitsOnly(content []byte) string {
	var b strings.Builder
	for _, c := range content {
		if c >= '0' && c <= '9' {
			b.WriteByte(c)
		}
	}
	return b.String()
}
