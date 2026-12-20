# fuseji

A Go library and CLI that redacts credentials and personal information from incident-analysis logs and documents.
IP addresses, internal host names, and Azure resource names and IDs become keyed pseudonyms, so they can still be correlated after masking.

**Masking can miss things. Before publishing or sharing the output, always run the residual check and have a person review it.**
See [docs/masking-guide.md](docs/masking-guide.md) for the procedure and [docs/specs/test-spec-masker.md](docs/specs/test-spec-masker.md) for the specification.

## CLI

```sh
go install github.com/ingktds/fuseji/cmd/fuseji@latest

mkdir -p credential-input credential-output
MASK_KEY=<secret value> fuseji \
  -in credential-input/x.log -out credential-output/x.masked.log -map credential-output/x.map.tsv \
  -internal-domains corp.example.com
```

- Inputs must be under `credential-input/`, and the output and mapping under `credential-output/`, in the directory where you run the command.
- Symbolic links (and Windows directory junctions) are followed, and the actual location must be under the same directory. `credential-input/` and `credential-output/` themselves must not be links.
- `-internal-domains` (internal domains, comma-separated, no spaces) is required.
- Use `-known-values credential-input/<list>` to specify personal names, host names, and Azure resource names that appear without a clue (one `kind,value` per line; the kind is `name`, `host`, or `azres`).
- Treat `MASK_KEY` and the mapping as confidential.

## Supported formats

The input must be UTF-8 text. The output keeps the format of the input; fuseji does not convert between formats.

Masking works line by line, and values that are not recognized remain **without an error or a warning**. Always check the output before sharing it.

| Input | Support |
|---|---|
| Logs, `key: value` text | Supported |
| YAML, JSON | **Partial.** A value is recognized by its key only when both are on the same line. Values on the lines after the key (including YAML block scalars such as <code>password: &#124;</code>) and values in lists or arrays can remain, **including credentials** |
| CSV (comma-separated, with a header row of 2 or more columns) | Supported. Columns are recognized by their header names. A row whose column count differs from the header, or a cell that contains a line break, is an error. **An empty line or a line without a comma ends the table without an error, and the rows after it are no longer masked by column.** A file with only one column is not treated as a table; add a second column, or list the names with `-known-values` |
| XML | **Partial; do not rely on it.** Credentials, personal names, host names, and health information can remain, for example when the key is in an attribute or the value is on its own line |
| TSV, semicolon-separated files, Markdown tables | **Not supported as tables. No error is reported, and values that only the column name identifies, such as passwords, API keys, personal names, and host names, remain in the output.** Convert them to comma-separated CSV first |
| Text in other encodings (Shift_JIS, UTF-16, etc.) | Error. Convert it to UTF-8 first |
| Binary files (Microsoft Office, PDF, gzip, etc.) | Not supported. Extract the contents as UTF-8 text or CSV first |

The mapping (`-map`) is always tab-separated, with one `original<TAB>pseudonym` pair per line and no header.

## Library

```go
import "github.com/ingktds/fuseji"

masker, err := fuseji.NewMasker(key)
if err != nil {
	return err
}
masker.SetInternalDomains([]string{"corp.example.com"}) // if not set, internal domains are not masked
masked, err := masker.Mask(text)
```

## Development

Run "Dev Containers: Reopen in Container" in VS Code to start a development environment with Go and golangci-lint installed.

```sh
gofmt -l . && golangci-lint run ./... && go test -race ./...
d=$(mktemp -d) && MASKDATA_COVERDIR=$d go test -count=1 ./... && go tool covdata percent -i=$d  # coverage
```

## License

[Apache-2.0](LICENSE)
