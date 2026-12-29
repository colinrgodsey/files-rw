package filesrw

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeBlockFixture(t *testing.T, content string, mode os.FileMode) (string, *Access, string) {
	t.Helper()
	tempDir, acc := helperSetupAccess(t)
	path := filepath.Join(tempDir, "blocks.txt")
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return path, acc, tempDir
}

func TestApplyEditBlocksAtomicAndOrdered(t *testing.T) {
	path, acc, cwd := writeBlockFixture(t, "alpha\nbeta\ngamma\n", 0o640)
	blocks := []EditBlock{{Old: "alpha", New: "beta"}, {Old: "beta\ngamma", New: "delta"}}
	result, err := ApplyEditBlocks(acc, "blocks.txt", cwd, blocks, false)
	if err != nil {
		t.Fatalf("ApplyEditBlocks: %v", err)
	}
	if result.Blocks != 2 || result.LinesAdded != 1 || result.LinesRemoved != 2 {
		t.Fatalf("unexpected result: %+v", result)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "beta\ndelta\n" {
		t.Fatalf("got %q", data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode changed to %o", info.Mode().Perm())
	}
}

func TestApplyEditBlocksFailureLeavesBytesAndReportsAll(t *testing.T) {
	path, acc, cwd := writeBlockFixture(t, "one\ntwo\ntwo\nthree\n", 0o600)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blocks := []EditBlock{{Old: "one", New: "changed"}, {Old: "missing", New: "x"}, {Old: "changed", New: "one"}, {Old: "two", New: "z"}}
	_, err = ApplyEditBlocks(acc, "blocks.txt", cwd, blocks, false)
	if err == nil {
		t.Fatal("expected an error")
	}
	blockErr, ok := err.(*EditBlocksError)
	if !ok {
		t.Fatalf("error type %T: %v", err, err)
	}
	if len(blockErr.Failures) != 2 {
		t.Fatalf("failures: %+v", blockErr.Failures)
	}
	if !strings.Contains(blockErr.Failures[1].Reason, "appears 2 times") || blockErr.Failures[1].ClosestLine != 2 {
		t.Fatalf("duplicate-match diagnostic: %+v", blockErr.Failures[1])
	}
	for _, failure := range blockErr.Failures {
		if failure.ClosestLine < 1 || failure.ClosestText == "" {
			t.Errorf("missing closest line: %+v", failure)
		}
	}
	if !strings.Contains(err.Error(), "block 2") || !strings.Contains(err.Error(), "block 4") {
		t.Errorf("error does not name every failure: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("file changed: before %q after %q", before, after)
	}
}

func TestApplyEditBlocksDeleteAndNoFinalNewline(t *testing.T) {
	path, acc, cwd := writeBlockFixture(t, "keep\nremove", 0o600)
	_, err := ApplyEditBlocks(acc, "blocks.txt", cwd, []EditBlock{{Old: "remove", New: ""}}, false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "keep\n" {
		t.Fatalf("got %q", data)
	}
}

func TestParseEditBlocksCRLFAndMarkers(t *testing.T) {
	input := "<<<<<<< SEARCH\r\nold\r\nvalue\r\n=======\r\nnew\r\nvalue\r\n>>>>>>> REPLACE\r\n"
	blocks, err := ParseEditBlocks(input, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].Old != "old\r\nvalue" || blocks[0].New != "new\r\nvalue" {
		t.Fatalf("blocks: %+v", blocks)
	}
	custom, err := ParseEditBlocks("@@ SEARCH\n<<<<<<< SEARCH\n@@\nnew\n@@ REPLACE\n", "@@")
	if err != nil {
		t.Fatal(err)
	}
	if len(custom) != 1 || custom[0].Old != "<<<<<<< SEARCH" || custom[0].New != "new" {
		t.Fatalf("custom blocks: %+v", custom)
	}
}

func TestApplyEditBlocksDryRun(t *testing.T) {
	path, acc, cwd := writeBlockFixture(t, "before\n", 0o600)
	result, err := ApplyEditBlocks(acc, "blocks.txt", cwd, []EditBlock{{Old: "before", New: "after"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Diff == "" || !strings.Contains(result.Diff, "after") {
		t.Fatalf("diff: %q", result.Diff)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "before\n" {
		t.Fatalf("dry run wrote %q", data)
	}
}

func TestEditFileEscapeHintDoesNotChangeFile(t *testing.T) {
	path, acc, cwd := writeBlockFixture(t, "first\nsecond\tvalue\n", 0o600)
	err := EditFile(acc, "blocks.txt", cwd, "first\\nsecond\\tvalue", "replacement", false)
	if err == nil {
		t.Fatal("expected not-found error")
	}
	diagnosticErr, ok := err.(interface{ Diagnostics() []string })
	if !ok || len(diagnosticErr.Diagnostics()) == 0 {
		t.Fatalf("expected escape diagnostic, got %T %v", err, err)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != "first\nsecond\tvalue\n" {
		t.Fatalf("file changed: %q", data)
	}
}
