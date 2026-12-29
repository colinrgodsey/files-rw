---
name: files-rw
description: Per-directory, allowlist-gated filesystem tool. Use it for any file CRUD inside a gated workspace instead of a generic shell.
always_load: true
---

# files-rw

The preferred way to do file CRUD inside a gated workspace. Every invocation reads `FILES_RW_ACCESS` from CWD; missing/invalid = everything denied. No partial-trust fallback.

**Use `edit`, not a script that edits a file.** If text must pass through a shell and another language, put it in a scratchpad and pass the scratchpad macro instead of constructing an editing script.

**Four things to know:**

1. Run `files-rw access` from CWD to see exactly what you are allowed, rather than guessing from read/write error messages.
2. `FILES_RW_ACCESS` itself is always read-only to files-rw, no matter what rules it grants. The tool cant widen its own permissions.
3. `files-rw write` rejects empty content by default - pass `--allow-empty` if you really need a zero-byte file.
4. **Relative paths resolve against the process working directory.** Prefer absolute paths for anything outside it. When a relative path fails, the not-found error prints the resolved absolute path.

## Tool-call examples: stdin contains real line breaks

The examples below show the tool call and its `stdin` field. YAML is used only to make multiline values and real line breaks visible; pass the same values through your tool runner. Do not replace real line breaks with spelled-out `\n` sequences.

Write a multiline file:

```yaml
command: files-rw
args: [write, example.txt]
stdin: |
  first line
  second line
```

Append verbatim:

```yaml
command: files-rw
args: [append, example.txt]
stdin: |
  another line
```

Make two exact edits in one call:

```yaml
command: files-rw
args: [edit, example.txt, --blocks]
stdin: |
  <<<<<<< SEARCH
  old text
  =======
  new text
  >>>>>>> REPLACE
  <<<<<<< SEARCH
  second old text
  =======
  second new text
  >>>>>>> REPLACE
```

Use `--dry-run` to see the diff without writing, or `--marker PREFIX` when the file itself contains the default marker lines. A custom prefix produces `PREFIX SEARCH`, `PREFIX`, and `PREFIX REPLACE` marker lines.

The existing single-edit flags remain available:

```yaml
command: files-rw
args: [edit, example.txt, --old, old text, --new, new text]
```

## Shell examples (shell only)

Use these only when a shell is genuinely required. They are secondary to the tool-call examples above.

```sh
cat <<'EOF' | files-rw write example.txt
first line
second line
EOF

files-rw edit example.txt --blocks <<'EOF'
<<<<<<< SEARCH
old text
=======
new text
>>>>>>> REPLACE
EOF
```

## Multiple exact edits

`files-rw edit <path> --blocks` reads any number of plain-text blocks from standard input:

```
<<<<<<< SEARCH
exact old text
=======
new text
>>>>>>> REPLACE
```

- Text is not escaped or decoded. Each old text must match exactly once. Blocks apply in order, each to the result of the previous block.
- Validation is all-or-nothing. If any block fails, the file is untouched and the error names every failed block, the reason, and the closest line in the original file.
- An empty new text deletes the old text. Writing is atomic and preserves the file mode.
- Marker lines count only when they are alone on a line. Use `--marker PREFIX` for files containing marker-like text.
- The line ending immediately before a marker is structural. Add a blank content line when the text itself needs a trailing line break.
- `--dry-run` shows the diff and writes nothing. A normal successful call reports blocks applied and lines added/removed.
- Equal prefix and suffix lines are skipped before diff comparison. `--dry-run` emits unified `@@` hunks with three context lines.

### Whole-line deletion

When the replace part has no lines and the old text covers whole lines, files-rw also removes their line break. Deleting `b` from three lines `a`, `b`, `c` leaves `a`, `c`, not an empty line. If the old text is only part of a line, only that text is removed and the line break stays. A replace part containing one blank line is different: it leaves an empty line instead of deleting the line and its break.

```yaml
command: files-rw
args: [edit, example.txt, --blocks]
stdin: |
  <<<<<<< SEARCH
  b
  =======
  >>>>>>> REPLACE
```

## Hints never change the text

- `write` and `append` keep input verbatim. If it contains two or more spelled-out `\n` sequences and no real line break, a single warning is written to stderr after the successful call.
- If an `edit` old text is not found, but would match with `\n`, `\t`, or doubled backslashes interpreted as real characters, a hint is written to stderr. The tool never applies that interpretation by itself.
- If the file uses CRLF and the old text would match after bare LF line breaks are converted to CRLF, the hint says so. No conversion is applied automatically.
- Hints do not change the exit status of a successful write or append.

`append` is verbatim: no newlines, whitespace, or separators are added. It is an in-place append, not the atomic swap used by `write`.

For binary files (images, audio, PDFs), use `files-rw cat <path>`; `read` refuses binary content. For everything else, `files-rw <command> --help` has the syntax.
