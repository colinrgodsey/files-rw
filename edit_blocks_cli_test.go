package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resetEditCommandFlags() {
	for _, name := range []string{"old", "new", "replace-all", "blocks", "dry-run", "marker"} {
		if flag := editCmd.Flags().Lookup(name); flag != nil {
			flag.Changed = false
			_ = flag.Value.Set(flag.DefValue)
		}
	}
	editOld, editNew, editMarker = "", "", ""
	editReplaceAll, editBlocks, editDryRun = false, false, false
}

func setupEditBlocksCLI(t *testing.T, access string) (string, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	tempDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tempDir, "FILES_RW_ACCESS"), []byte(access), 0o600); err != nil {
		t.Fatal(err)
	}
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tempDir); err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr, oldIn := rootCmd.OutOrStdout(), rootCmd.ErrOrStderr(), rootCmd.InOrStdin()
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	rootCmd.SetOut(out)
	rootCmd.SetErr(errOut)
	resetEditCommandFlags()
	t.Cleanup(func() {
		_ = os.Chdir(oldWD)
		rootCmd.SetOut(oldOut)
		rootCmd.SetErr(oldErr)
		rootCmd.SetIn(oldIn)
		resetEditCommandFlags()
	})
	return tempDir, out, errOut
}

func runEditBlocksCLI(args []string, input string, out, errOut *bytes.Buffer) error {
	resetEditCommandFlags()
	out.Reset()
	errOut.Reset()
	rootCmd.SetArgs(args)
	rootCmd.SetIn(strings.NewReader(input))
	return rootCmd.Execute()
}

func TestEditBlocksCommandDryRunWriteAndFailure(t *testing.T) {
	dir, out, errOut := setupEditBlocksCLI(t, "w: .\n")
	target := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(target, []byte("one\ntwo\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	input := "<<<<<<< SEARCH\none\n=======\nuno\n>>>>>>> REPLACE\n<<<<<<< SEARCH\nuno\ntwo\n=======\ndone\n>>>>>>> REPLACE\n"
	if err := runEditBlocksCLI([]string{"edit", "--blocks", "--dry-run", "sample.txt"}, input, out, errOut); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if !strings.Contains(out.String(), "done") {
		t.Fatalf("dry-run diff: %q", out.String())
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "one\ntwo\n" {
		t.Fatalf("dry run changed file: %q", data)
	}
	if err := runEditBlocksCLI([]string{"edit", "--blocks", "sample.txt"}, input, out, errOut); err != nil {
		t.Fatalf("write: %v", err)
	}
	if !strings.Contains(out.String(), "blocks applied: 2") {
		t.Fatalf("summary: %q", out.String())
	}
	data, err = os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "done\n" {
		t.Fatalf("got %q", data)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode: %o", info.Mode().Perm())
	}

	if err := os.WriteFile(target, []byte("one\ntwo\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(target)
	failureInput := "<<<<<<< SEARCH\none\n=======\nuno\n>>>>>>> REPLACE\n<<<<<<< SEARCH\nmissing\n=======\nx\n>>>>>>> REPLACE\n"
	if err := runEditBlocksCLI([]string{"edit", "--blocks", "sample.txt"}, failureInput, out, errOut); err == nil {
		t.Fatal("expected failed block")
	} else if !strings.Contains(err.Error(), "block 2") || !strings.Contains(err.Error(), "closest line") {
		t.Fatalf("error: %v", err)
	}
	after, _ := os.ReadFile(target)
	if !bytes.Equal(before, after) {
		t.Fatalf("failed blocks changed file: before %q after %q", before, after)
	}
}

func TestEditBlocksCommandCustomMarker(t *testing.T) {
	dir, out, errOut := setupEditBlocksCLI(t, "w: .\n")
	if err := os.WriteFile(filepath.Join(dir, "sample.txt"), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	input := "@@ SEARCH\none\n@@\nuno\n@@ REPLACE\n"
	if err := runEditBlocksCLI([]string{"edit", "--blocks", "--marker", "@@", "sample.txt"}, input, out, errOut); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "sample.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "uno\n" {
		t.Fatalf("got %q", data)
	}
}

func TestWriteAndAppendSpelledNewlineHints(t *testing.T) {
	dir, out, errOut := setupEditBlocksCLI(t, "w: .\n")
	input := "one\\ntwo\\n"
	if err := runEditBlocksCLI([]string{"write", "sample.txt"}, input, out, errOut); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut.String(), "warning") {
		t.Fatalf("write warning: %q", errOut.String())
	}
	data, err := os.ReadFile(filepath.Join(dir, "sample.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != input {
		t.Fatalf("write changed bytes: %q", data)
	}
	if err := runEditBlocksCLI([]string{"append", "sample.txt"}, input, out, errOut); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut.String(), "warning") {
		t.Fatalf("append warning: %q", errOut.String())
	}
	data, err = os.ReadFile(filepath.Join(dir, "sample.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != input+input {
		t.Fatalf("append changed bytes: %q", data)
	}

	script := "printf '%s\\n'\nprintf '%s\\n'\n"
	if err := runEditBlocksCLI([]string{"write", "script.txt"}, script, out, errOut); err != nil {
		t.Fatal(err)
	}
	if errOut.String() != "" {
		t.Fatalf("real-line-break script warned: %q", errOut.String())
	}
}

func TestEditCommandEscapeHintUsesStderr(t *testing.T) {
	dir, out, errOut := setupEditBlocksCLI(t, "w: .\n")
	target := filepath.Join(dir, "sample.txt")
	original := "first\nsecond\tvalue\n"
	if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runEditBlocksCLI([]string{"edit", "--old", "first\\nsecond\\tvalue", "--new", "replacement", "sample.txt"}, "", out, errOut); err == nil {
		t.Fatal("expected not-found error")
	}
	if !strings.Contains(errOut.String(), "interpreting") {
		t.Fatalf("stderr hint: %q", errOut.String())
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != original {
		t.Fatalf("hint changed file: %q", data)
	}
}

func TestEditBlocksCommandHonorsReadOnlyAccess(t *testing.T) {
	dir, out, errOut := setupEditBlocksCLI(t, "r: .\n")
	target := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(target, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	input := "<<<<<<< SEARCH\none\n=======\ntwo\n>>>>>>> REPLACE\n"
	if err := runEditBlocksCLI([]string{"edit", "--blocks", "sample.txt"}, input, out, errOut); err == nil {
		t.Fatal("expected access denial")
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "one\n" {
		t.Fatalf("denied edit changed file: %q", data)
	}
}

func TestSpelledNewlineWarningBoundaries(t *testing.T) {
	for _, test := range []struct {
		name  string
		input string
		want  bool
	}{
		{name: "two escapes without real newline", input: "one\\ntwo\\n", want: true},
		{name: "one escape", input: "one\\n", want: false},
		{name: "real line breaks", input: "printf '%s\\n'\nprintf '%s\\n'\n", want: false},
		{name: "doubled backslashes", input: `one\\ntwo\\n`, want: true},
		{name: "plain text", input: "one two", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := spelledNewlineWarning(test.input) != ""
			if got != test.want {
				t.Fatalf("warning=%v, want %v", got, test.want)
			}
		})
	}
}

type testDiagnosticError struct{}

func (testDiagnosticError) Error() string         { return "diagnostic" }
func (testDiagnosticError) Diagnostics() []string { return []string{"wrapped hint"} }

func TestEditDiagnosticsSurviveWrapping(t *testing.T) {
	_, _, errOut := setupEditBlocksCLI(t, "w: .\n")
	printEditDiagnostics(rootCmd, fmt.Errorf("wrapped: %w", testDiagnosticError{}))
	if !strings.Contains(errOut.String(), "wrapped hint") {
		t.Fatalf("wrapped diagnostic was lost: %q", errOut.String())
	}
}
