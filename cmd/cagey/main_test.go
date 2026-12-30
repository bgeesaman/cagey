package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/bgeesaman/cagey/internal/execbox"
	"github.com/bgeesaman/cagey/internal/paths"
)

func TestSecurityRegressionH3CmdExecFlagParsingFailClosed(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(tmp, "MUST_NEVER_EXECUTE")
	dangerCmd := "touch " + marker

	failClosedCases := []struct {
		name string
		args []string
	}{
		{"empty -x arg", []string{"-c", dangerCmd, "-x", ""}},
		{"whitespace -x arg", []string{"-c", dangerCmd, "-x", "   "}},
		{"empty -x= arg", []string{"-c", dangerCmd, "-x="}},
		{"empty --exec-token= arg", []string{"-c", dangerCmd, "--exec-token="}},
		{"missing -x arg at EOF", []string{"-c", dangerCmd, "-x"}},
		{"missing --exec-token arg at EOF", []string{"-c", dangerCmd, "--exec-token"}},
		{"missing -exec-token arg at EOF", []string{"-c", dangerCmd, "-exec-token"}},
		{"unknown flag before -x", []string{"-c", dangerCmd, "--unknown", "-x", "bad"}},
		{"unknown flag after -x", []string{"-c", dangerCmd, "-x", "bad", "--unknown"}},
		{"extra positional arg with -c and -x", []string{"-c", dangerCmd, "extra-arg", "-x", "bad"}},
		{"missing -c arg with -x", []string{"-x", "bad", "-c"}},
		{"missing --workspace arg with -x", []string{"-c", dangerCmd, "-x", "bad", "--workspace"}},
		{"duplicate -c with -x", []string{"-c", "echo safe", "-c", dangerCmd, "-x", "bad"}},
		{"duplicate -c= with -x", []string{"-c=echo safe", "-c", dangerCmd, "-x", "bad"}},
		{"duplicate -x flags", []string{"-c", dangerCmd, "-x", "tok1", "-x", "tok2"}},
		{"duplicate -x= and --exec-token=", []string{"-c", dangerCmd, "-x=tok1", "--exec-token=tok2"}},
		{"pre-scan --workspace followed directly by -x", []string{"--workspace", "-x"}},
		{"pre-scan --harness followed directly by --exec-token", []string{"--harness", "--exec-token"}},
		{"pre-scan --cwd followed by -x=tok then unknown flag", []string{"--cwd", "-x=tok", "--unknown"}},
	}

	for _, tc := range failClosedCases {
		var outBuf, errBuf bytes.Buffer
		code := runCmdExec(context.Background(), tc.args, execbox.Options{
			Layout:        layout,
			AdminSockPath: filepath.Join(tmp, "no-daemon.sock"),
			NoAutoStart:   true,
			Stdout:        &outBuf,
			Stderr:        &errBuf,
		})
		if code != execbox.ExitFailClosed {
			t.Fatalf("H-3 regression (%s): args=%q exited %d, want ExitFailClosed (%d); stderr=%q",
				tc.name, tc.args, code, execbox.ExitFailClosed, errBuf.String())
		}
		if outBuf.Len() != 0 {
			t.Fatalf("H-3 regression (%s): unexpected stdout %q", tc.name, outBuf.String())
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatalf("CRITICAL H-3 regression (%s): command executed unsandboxed!", tc.name)
		}
	}

	// Non-token CLI usage errors (without -x) must exit 2 and ALSO never execute anything!
	usageErrorCases := []struct {
		name string
		args []string
	}{
		{"unknown flag without -x", []string{"-c", dangerCmd, "--unknown"}},
		{"extra positional arg with -c without -x", []string{"-c", dangerCmd, "extra-arg"}},
		{"missing -c arg", []string{"-c"}},
		{"missing --workspace arg", []string{"--workspace"}},
		{"duplicate -c without -x", []string{"-c", "echo safe", "-c", dangerCmd}},
	}
	for _, tc := range usageErrorCases {
		var outBuf, errBuf bytes.Buffer
		code := runCmdExec(context.Background(), tc.args, execbox.Options{
			Layout:        layout,
			AdminSockPath: filepath.Join(tmp, "no-daemon.sock"),
			NoAutoStart:   true,
			Stdout:        &outBuf,
			Stderr:        &errBuf,
		})
		if code != 2 {
			t.Fatalf("H-3 usage check (%s): args=%q exited %d, want 2; stderr=%q",
				tc.name, tc.args, code, errBuf.String())
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatalf("CRITICAL (%s): command executed on invalid CLI flags!", tc.name)
		}
	}
}
