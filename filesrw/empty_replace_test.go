package filesrw

import (
	"os"
	"testing"
)

func TestEmptyReplacementLineVersusNoReplacementLines(t *testing.T) {
	for _, test := range []struct {
		name          string
		input         string
		want          string
		wantLineCount int
	}{
		{
			name:          "one empty replacement line",
			input:         "<<<<<<< SEARCH\nb\n=======\n\n>>>>>>> REPLACE\n",
			want:          "a\n\nc\n",
			wantLineCount: 1,
		},
		{
			name:          "no replacement lines",
			input:         "<<<<<<< SEARCH\nb\n=======\n>>>>>>> REPLACE\n",
			want:          "a\nc\n",
			wantLineCount: 0,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			path, acc, cwd := writeBlockFixture(t, "a\nb\nc\n", 0o600)
			blocks, err := ParseEditBlocks(test.input, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(blocks) != 1 || blocks[0].NewLineCount != test.wantLineCount {
				t.Fatalf("replacement line metadata: %+v", blocks)
			}
			if _, err := ApplyEditBlocks(acc, "blocks.txt", cwd, blocks, false); err != nil {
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
