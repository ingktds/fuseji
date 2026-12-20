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
