package filesrw

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestLargeFileEditUsesLocalizedDiff(t *testing.T) {
	var content strings.Builder
	for i := 1; i <= 5000; i++ {
		fmt.Fprintf(&content, "line %d\n", i)
	}
	path, acc, cwd := writeBlockFixture(t, content.String(), 0o600)
	blocks := []EditBlock{{Old: "line 2500", New: "changed"}}
	result, err := ApplyEditBlocks(acc, "blocks.txt", cwd, blocks, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.LinesAdded != 1 || result.LinesRemoved != 1 {
		t.Fatalf("large-file counts: %+v", result)
	}

	dryPath, dryAcc, dryCWD := writeBlockFixture(t, content.String(), 0o600)
	dryResult, err := ApplyEditBlocks(dryAcc, "blocks.txt", dryCWD, blocks, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dryResult.Diff, "@@") {
		t.Fatalf("missing hunk header: %q", dryResult.Diff)
	}
	if strings.Count(dryResult.Diff, "\n") > 30 {
		t.Fatalf("dry-run printed too much of a 5000-line file: %d lines", strings.Count(dryResult.Diff, "\n"))
	}
	if strings.Contains(dryResult.Diff, "line 1\n") || strings.Contains(dryResult.Diff, "line 4999\n") {
		t.Fatalf("dry-run included unrelated lines: %q", dryResult.Diff)
	}
	if !strings.Contains(dryResult.Diff, "changed") {
		t.Fatalf("diff missing change: %q", dryResult.Diff)
	}
	data, err := os.ReadFile(dryPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != content.String() {
		t.Fatal("dry run changed the large file")
	}
	_ = path
	expected := strings.Replace(content.String(), "line 2500", "changed", 1)
	if err := PatchFile(dryAcc, "blocks.txt", dryCWD, dryResult.Diff); err != nil {
		t.Fatalf("large-file patch failed: %v", err)
	}
	data, err = os.ReadFile(dryPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != expected {
		t.Fatal("large-file patch produced incorrect content")
	}
}

func TestDryRunDiffIsPatchReadable(t *testing.T) {
	before := "one\ntwo\nthree\nfour\nfive\nsix\nseven\n"
	after := "one\ntwo\nTHREE\nfour\nfive\nsix\nseven\n"
	diff, _, _ := makeEditDiff(before, after)
	if !strings.Contains(diff, "@@ -") {
		t.Fatalf("missing unified hunk: %q", diff)
	}
	path, acc, cwd := writeBlockFixture(t, before, 0o600)
	if err := PatchFile(acc, "blocks.txt", cwd, diff); err != nil {
		t.Fatalf("patch could not read generated diff: %v\n%s", err, diff)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != after {
		t.Fatalf("patched %q, want %q", data, after)
	}
}

func TestWholeLineDeletionRemovesLineBreak(t *testing.T) {
	for _, test := range []struct {
		name, content, old, want string
	}{
		{name: "LF", content: "a\nb\nc\n", old: "b", want: "a\nc\n"},
		{name: "CRLF", content: "a\r\nb\r\nc\r\n", old: "b", want: "a\r\nc\r\n"},
		{name: "old includes break", content: "a\nb\nc\n", old: "b\n", want: "a\nc\n"},
		{name: "old includes preceding break", content: "a\nb\nc\n", old: "\nb", want: "a\nc\n"},
		{name: "partial line", content: "a\nb c\n", old: "b", want: "a\n c\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path, acc, cwd := writeBlockFixture(t, test.content, 0o600)
			_, err := ApplyEditBlocks(acc, "blocks.txt", cwd, []EditBlock{{Old: test.old, New: ""}}, false)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != test.want {
				t.Fatalf("got %q, want %q", data, test.want)
			}
		})
	}
}

func TestEditFileCRLFFHint(t *testing.T) {
	content := "first\r\nsecond\r\n"
	path, acc, cwd := writeBlockFixture(t, content, 0o600)
	err := EditFile(acc, "blocks.txt", cwd, "first\nsecond", "replacement", false)
	if err == nil {
		t.Fatal("expected not-found error")
	}
	diagnostic, ok := err.(interface{ Diagnostics() []string })
	if !ok || len(diagnostic.Diagnostics()) == 0 || !strings.Contains(diagnostic.Diagnostics()[0], "CRLF") {
		t.Fatalf("expected CRLF hint, got %T %v", err, err)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != content {
		t.Fatalf("hint changed file: %q", data)
	}
}
