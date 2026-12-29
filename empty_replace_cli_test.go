package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEmptyReplacementLineVersusNoLinesCommand(t *testing.T) {
	for _, test := range []struct {
		name, input, want string
	}{
		{name: "one empty line", input: "<<<<<<< SEARCH\nb\n=======\n\n>>>>>>> REPLACE\n", want: "a\n\nc\n"},
		{name: "no lines", input: "<<<<<<< SEARCH\nb\n=======\n>>>>>>> REPLACE\n", want: "a\nc\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir, out, errOut := setupEditBlocksCLI(t, "w: .\n")
			target := filepath.Join(dir, "sample.txt")
			if err := os.WriteFile(target, []byte("a\nb\nc\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := runEditBlocksCLI([]string{"edit", "--blocks", "sample.txt"}, test.input, out, errOut); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != test.want {
				t.Fatalf("got %q, want %q", data, test.want)
			}
		})
	}
}
