package filesrw

import (
	"os"
	"strings"
	"testing"
)

func TestApplyEditBlocksCRLFWithoutFinalNewline(t *testing.T) {
	path, acc, cwd := writeBlockFixture(t, "old\r\nvalue", 0o600)
	_, err := ApplyEditBlocks(acc, "blocks.txt", cwd, []EditBlock{{Old: "old\r\nvalue", New: "new\r\nvalue"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new\r\nvalue" {
		t.Fatalf("got %q", data)
	}
}

func TestParseEditBlocksTrailingNewlineAndInlineMarker(t *testing.T) {
	blocks, err := ParseEditBlocks("<<<<<<< SEARCH\nfoo\n\n=======\nbar\n\n>>>>>>> REPLACE\n", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].Old != "foo\n" || blocks[0].New != "bar\n" {
		t.Fatalf("trailing newline blocks: %+v", blocks)
	}
	blocks, err = ParseEditBlocks("<<<<<<< SEARCH\nprefix <<<<<<< SEARCH suffix\n=======\nnew\n>>>>>>> REPLACE\n", "")
	if err != nil {
		t.Fatal(err)
	}
	if blocks[0].Old != "prefix <<<<<<< SEARCH suffix" {
		t.Fatalf("inline marker was treated as a delimiter: %+v", blocks[0])
	}
}

func TestApplyEditBlocksPreservesLiteralCharacters(t *testing.T) {
	oldText := `a "quoted" $HOME \\server\path\n`
	newText := `b "new" $VALUE \\other\t`
	content := "prefix\n" + oldText + "\nsuffix"
	path, acc, cwd := writeBlockFixture(t, content, 0o600)
	_, err := ApplyEditBlocks(acc, "blocks.txt", cwd, []EditBlock{{Old: oldText, New: newText}}, false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	expected := "prefix\n" + newText + "\nsuffix"
	if string(data) != expected {
		t.Fatalf("got %q, want %q", data, expected)
	}
}

func TestEditFileDoubledBackslashHint(t *testing.T) {
	content := `C:\temp` + "\n"
	path, acc, cwd := writeBlockFixture(t, content, 0o600)
	oldText := `C:\\temp`
	err := EditFile(acc, "blocks.txt", cwd, oldText, "replacement", false)
	if err == nil {
		t.Fatal("expected not-found error")
	}
	diagnostic, ok := err.(interface{ Diagnostics() []string })
	if !ok || len(diagnostic.Diagnostics()) == 0 || !strings.Contains(diagnostic.Diagnostics()[0], "single backslash") {
		t.Fatalf("expected doubled-backslash hint, got %T %v", err, err)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != content {
		t.Fatalf("hint changed file: %q", data)
	}
}

func TestApplyEditBlocksFailureClosestLineUsesOriginal(t *testing.T) {
	_, acc, cwd := writeBlockFixture(t, "one\ntwo\nthree\n", 0o600)
	_, err := ApplyEditBlocks(acc, "blocks.txt", cwd, []EditBlock{{Old: "one\ntwo", New: "changed"}, {Old: "two", New: "x"}}, false)
	if err == nil {
		t.Fatal("expected not-found error")
	}
	blockErr := err.(*EditBlocksError)
	if len(blockErr.Failures) != 1 || blockErr.Failures[0].ClosestLine != 2 {
		t.Fatalf("closest line should refer to original file: %+v", blockErr.Failures)
	}
}

func TestApplyEditBlocksFailureHintUsesOriginalSnapshot(t *testing.T) {
	_, acc, cwd := writeBlockFixture(t, "first\nsecond\n", 0o600)
	_, err := ApplyEditBlocks(acc, "blocks.txt", cwd, []EditBlock{{Old: "first", New: "missing"}, {Old: "missing\\nsecond", New: "x"}}, false)
	if err == nil {
		t.Fatal("expected not-found error")
	}
	blockErr := err.(*EditBlocksError)
	if len(blockErr.Failures) != 1 || blockErr.Failures[0].Hint != "" {
		t.Fatalf("hint should use original snapshot, not simulated content: %+v", blockErr.Failures)
	}
}

func TestEditDiffCountsAgreeWithDryRunDiff(t *testing.T) {
	before, after := "alpha\nbeta\ngamma\n", "beta\ndelta\n"
	_, added, removed := makeEditDiff(before, after)
	countAdded, countRemoved := countEditChanges(before, after)
	if added != countAdded || removed != countRemoved {
		t.Fatalf("diff counts %d/%d differ from normal counts %d/%d", added, removed, countAdded, countRemoved)
	}
}

func TestEditDiffEdgeCases(t *testing.T) {
	for _, test := range []struct {
		name           string
		before, after  string
		added, removed int
	}{
		{name: "identical", before: "same\n", after: "same\n", added: 0, removed: 0},
		{name: "empty before", before: "", after: "x\n", added: 1, removed: 0},
		{name: "empty after", before: "x\n", after: "", added: 0, removed: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, added, removed := makeEditDiff(test.before, test.after)
			countAdded, countRemoved := countEditChanges(test.before, test.after)
			if added != test.added || removed != test.removed || countAdded != added || countRemoved != removed {
				t.Fatalf("diff %d/%d, normal %d/%d, want %d/%d", added, removed, countAdded, countRemoved, test.added, test.removed)
			}
		})
	}

	t.Run("large fallback", func(t *testing.T) {
		before := strings.Repeat("same\n", 2001)
		after := "different\n"
		_, added, removed := makeEditDiff(before, after)
		countAdded, countRemoved := countEditChanges(before, after)
		if added != 1 || removed != 2001 || countAdded != added || countRemoved != removed {
			t.Fatalf("fallback diff %d/%d, normal %d/%d", added, removed, countAdded, countRemoved)
		}
	})
}
