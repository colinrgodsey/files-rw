package filesrw

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestLargeFallbackUsesBlockCounts(t *testing.T) {
	var content strings.Builder
	for i := 1; i <= 5000; i++ {
		fmt.Fprintf(&content, "line %d\n", i)
	}
	_, acc, cwd := writeBlockFixture(t, content.String(), 0o600)
	blocks := []EditBlock{{Old: "line 1\n", New: "first\n"}, {Old: "line 5000\n", New: "last\n"}}
	result, err := ApplyEditBlocks(acc, "blocks.txt", cwd, blocks, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.LinesAdded != 2 || result.LinesRemoved != 2 {
		t.Fatalf("fallback should use block counts: %+v", result)
	}
}

func TestMultipleHunksPatchReadable(t *testing.T) {
	var before, after strings.Builder
	for i := 1; i <= 20; i++ {
		fmt.Fprintf(&before, "line %d\n", i)
		line := fmt.Sprintf("line %d\n", i)
		if i == 2 {
			line = "second\n"
		}
		if i == 18 {
			line = "eighteenth\n"
		}
		fmt.Fprint(&after, line)
	}
	diff, _, _ := makeEditDiff(before.String(), after.String())
	if strings.Count(diff, "@@ -") != 2 {
		t.Fatalf("expected two hunks: %q", diff)
	}
	path, acc, cwd := writeBlockFixture(t, before.String(), 0o600)
	if err := PatchFile(acc, "blocks.txt", cwd, diff); err != nil {
		t.Fatalf("patch failed: %v\n%s", err, diff)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != after.String() {
		t.Fatalf("patched content mismatch")
	}
}

func TestNoFinalNewlineDiffPatchReadable(t *testing.T) {
	before, after := "a\nb", "a\nc"
	diff, _, _ := makeEditDiff(before, after)
	if !strings.Contains(diff, `\ No newline at end of file`) {
		t.Fatalf("missing no-newline marker: %q", diff)
	}
	path, acc, cwd := writeBlockFixture(t, before, 0o600)
	if err := PatchFile(acc, "blocks.txt", cwd, diff); err != nil {
		t.Fatalf("patch failed: %v\n%s", err, diff)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != after {
		t.Fatalf("got %q, want %q", data, after)
	}
}
