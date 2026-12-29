# files-rw

A per-directory, allowlist-gated file read/write/edit/patch/copy/move/delete/list/tail/append tool, built for giving AI agents real filesystem access without handing them an unrestricted shell.

Every invocation reads `FILES_RW_ACCESS` from the current working directory. No file, no access - there's no partial-trust fallback. Missing, unreadable, or invalid means everything is denied.

```
# FILES_RW_ACCESS
r: ../shared-docs
w: .
w: output
```

- `r:` grants read-only access to a directory (and everything under it).
- `w:` grants read-write access.
- Blank lines and `#` comments are ignored.
- Paths are relative to `FILES_RW_ACCESS`'s own directory, resolved to canonical absolute paths (symlinks included) so containment checks can't be fooled by a symlink or hardlink pointing outside the granted roots.
- `FILES_RW_ACCESS` can never be written to via `files-rw`, regardless of what rules it grants - only read.

## Commands

`read`, `write`, `edit`, `patch`, `copy`, `move`, `delete`, `list`, `tail`, `append`, `access` - each documented via `files-rw <command> --help`. There's no separate directory-creation command: `write` and `append` both create missing parent directories as a side effect.

### Multiple exact edits

`files-rw edit <path> --blocks` reads plain-text SEARCH/REPLACE blocks from standard input. Blocks are validated all-or-nothing, applied in order, and written atomically with the file mode preserved. Use `--dry-run` for a diff without writing, and `--marker PREFIX` when marker-like text occurs in the file.

`write` and `append` remain verbatim. They emit a stderr warning when input contains multiple spelled-out `\n` sequences and no real line break; an `edit` miss can also emit an escape-interpretation hint without applying it. See the bundled skill for tool-call examples with real multiline `stdin`.

## Install

Requires Go 1.21+ (no CGO). Install the latest release directly:

```bash
go install github.com/colinrgodsey/files-rw@latest
```

The binary lands in `$(go env GOPATH)/bin/files-rw` (usually `~/go/bin/files-rw`); make sure that directory is on your `PATH`.

To pin to a specific checkout instead, build from the source tree:

```bash
go build -o files-rw .
```

Verify the install with a one-line smoke test:

```bash
files-rw --help
```

## Origin and security testing

This started as part of [wackypub](https://github.com/colinrgodsey/wackypub), a folder-based AI agent CLI/SDK, and is vendored there as a git submodule (`tools/files-rw`) - that's still where the project's shared process lives: security testing methodology ([`docs/SWARM_TESTING.md`](https://github.com/colinrgodsey/wackypub/blob/main/docs/SWARM_TESTING.md)), the pass/fail checklist ([`.agents/SECURITY_TESTING.md`](https://github.com/colinrgodsey/wackypub/blob/main/.agents/SECURITY_TESTING.md)), and the full decision history ([`.agents/DECISIONS.md`](https://github.com/colinrgodsey/wackypub/blob/main/.agents/DECISIONS.md)).

## License

MIT
