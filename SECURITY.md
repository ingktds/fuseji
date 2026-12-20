# Security policy

## Supported versions

Security fixes are made for the latest release only.

## Reporting a vulnerability

Please do not open a public issue. Report it privately with
[GitHub private vulnerability reporting](https://github.com/ingktds/fuseji/security/advisories/new).

Include the version, the steps to reproduce, and the expected and actual results.

**Use only fictional data.** Never include real logs, credentials, personal information, `MASK_KEY`, or mapping files, even in a private report.

Examples of what to report:

- Credentials or personal information that the [masking guide](docs/masking-guide.md) says are removed, but that remain in the output
- Original values, or `MASK_KEY`, shown in pseudonyms or error messages
- Reading or writing files outside `credential-input/` and `credential-output/` with the CLI
