# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

fuseji is a Go library (package `fuseji` at the repository root) and CLI (`cmd/fuseji`) that redacts credentials and personal information from incident-analysis logs, and replaces IP addresses, internal host names, and Azure resource names and IDs with keyed pseudonyms. It has no external dependencies.

Write comments, error messages, documentation, and commit messages in English. The Japanese that remains is functional: key names and patterns in the detection rules, and test and spec example data. Do not translate it.

## Commands

```sh
gofmt -l .                  # any output means unformatted files (CI fails on it)
golangci-lint run ./...     # CI uses v2.2.1
go test -race ./...

go test ./cmd/fuseji -run 'TestSection4Examples/EX-12'   # run a single case by spec ID
go test ./cmd/fuseji -run 'EDGE20'

# Coverage. The tests run the CLI as a separate process, so go test -cover does not measure it correctly
d=$(mktemp -d) && MASKDATA_COVERDIR=$d go test -count=1 ./... && go tool covdata percent -i=$d
```

All tests live in `cmd/fuseji/main_test.go`. They build the CLI and check it from the outside (a few, such as those for `MaskText`, call the public API directly). Set `MASKDATA_BIN` to test an existing binary instead of building one.

## Spec first; implementation and tests are written independently

Write the implementation and the tests in separate Claude sessions. A session that has read function bodies must not write tests, and a session that has read `*_test.go` must not change the implementation. If the current session has already read the other side, stop and ask the user to start a new one. Subagents that inherit this conversation (forks) count as the same session.

Split a change in behavior into three sessions, run one after another on the same branch:

1. **Spec session**: decides the behavior with the user and updates the spec, without reading function bodies or `*_test.go`. It creates the branch, commits the spec, and then gives the user the prompts for the other two sessions (see below).
2. **Implementation session**: implements the spec and commits.
3. **Test session**: writes the tests, runs all of them, and commits once they pass. It may fix mistakes in the tests, but must not change the implementation or fit expected values to it. If a test fails because the implementation violates the spec, it stops and gives the user a prompt for a new implementation session with the ID, input, expected value, and actual output.

Afterwards the user returns to the spec session, which runs all the checks and, once the user agrees, pushes the branch and creates the pull request.

The spec session must end by giving two prompts, each in its own code block and ready to paste into a new session. Write them in the language the user is using, translating the templates if needed. Each prompt must stand on its own and include:

- The branch, the spec file, and the IDs to work on
- What not to read: `*_test.go` for the implementation session, function bodies for the test session
- For the test session, the cases to cover. Do not mention how the implementation works
- To commit, but not push

Templates:

```text
On branch <branch>, implement <IDs> in docs/specs/test-spec-masker.md. Do not read *_test.go. Run the checks in CLAUDE.md, and commit but do not push.
```

```text
On branch <branch>, write tests for <IDs> in docs/specs/test-spec-masker.md, covering <cases>. Do not read function bodies. Run all the tests. If one fails because the implementation violates the spec, do not change the implementation; report it as CLAUDE.md describes. Commit once they all pass, but do not push.
```

`docs/specs/test-spec-masker.md` is the source of truth for behavior, and is itself based on `docs/masking-guide.md`. Its IDs (`INV-*` invariants, `EX-*` examples, `EDGE-*` boundary and error cases, `Q-*` decisions) map to the tests. See sections 8 and 9 of the spec for the full rules.

- **When changing the implementation**: do not read or modify `*_test.go`. You may run the tests, but use only the ID, input, expected value, and actual output of a failure. Do not add special cases just to make a test pass.
- **When changing tests**: do not read function bodies; rely only on the spec and the public interface. Do not fit expected values to the implementation's output. If a test fails, report it.
- If behavior is missing from the spec, ambiguous, or contradictory, ask the user instead of interpreting it. Update the spec before the implementation and tests.

## Processing pipeline

`Masker.Mask` (`masker.go`) splits the whole input into lines and processes them in the order below. **The order matters**; understand the reason before changing it.

1. `tableColumns` (`table.go`): finds CSV tables with a header and decides how to treat each row's columns. Rows with the wrong number of columns or an unclosed quote become `irregular`.
2. `removeSecrets` (`secrets.go`): removes credentials from every line first, so that secrets never reach name collection or the mapping.
3. `collectNames` (`internalnames.go`): collects host and resource names from clues (`host=`, resource IDs, internal domains, CSV columns, etc.) across all lines. Names found this way are also replaced on lines without a clue, whether earlier or later.
4. `maskLine`: for each line, replaces Azure IDs → emails → CSV columns → "key: value" fields → values recognizable by shape (`rules.go`) → generic-word names → known personal names → internal domains → collected names → IPs. Azure IDs come first because their digit runs can look like card numbers.

When `Mask` cannot process a line (malformed CSV, pseudonym collision), it redacts that line and also returns an error. In that case the CLI writes neither the output nor the mapping. `MaskText` discards the error.

Conventions that span files:

- Key names in `fieldRules` (`rules.go`) apply to both "key: value" fields and CSV column names. The same goes for the host and Azure keys (`hostKeys` etc. in `internalnames.go`). Do not add a key to only one of the two paths.
- When adding a label, also add it to `replacedValue` in `values.go`, so that already replaced values are not replaced again.
- Use `shadow` (`boundary.go`) to find boundaries. It replaces escape sequences such as `\n` and `%2F` with filler of the same length, so byte offsets are preserved and values are taken from the original line. `_` also counts as a boundary (`replaceShape`).
- A single 1 MB line must work (EDGE-02). Avoid rescanning to the end of the line for every match.

## Handling confidential data

- Never write values, excerpts, or summaries from `credential-input/` or `credential-output/` (both git-ignored) to tracked files, commit messages, or external services. `MASK_KEY` and the mapping file are confidential too.
- Use only fictional data in tests and examples.
- Error messages must not include input line contents, known-values entries, or the key; give only the line number and the cause.
- The CLI restricts inputs to `credential-input/` and outputs to `credential-output/`. Do not loosen this.
