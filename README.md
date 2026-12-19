# fuseji

インシデント分析のログや資料から、認証情報・個人情報を伏せる Go のライブラリと CLI。
IPアドレス、社内のホスト名、Azure のリソース名と ID は鍵付きの仮名にするので、伏せた後も相関分析ができる。

**マスク漏れは起こりうる。出力を公開・共有する前に、必ず残留チェックと人の確認をすること。**
手順は [docs/masking-guide.md](docs/masking-guide.md)、仕様は [docs/specs/test-spec-masker.md](docs/specs/test-spec-masker.md) を参照。

## CLI

```sh
go install github.com/ingktds/fuseji/cmd/fuseji@latest

mkdir -p credential-input credential-output
MASK_KEY=<秘密の値> fuseji \
  -in credential-input/x.log -out credential-output/x.masked.log -map credential-output/x.map.tsv \
  -internal-domains corp.example.com
```

- 入力は、実行したディレクトリの `credential-input/` 配下、出力と対応表は `credential-output/` 配下だけ指定できる。
- `-internal-domains`（社内ドメイン、カンマ区切り、空白なし）は必須。
- `-known-values credential-input/<一覧>` で、手がかりのない氏名・ホスト名・Azure のリソース名を指定できる（1行に `種類,値`、種類は `name`・`host`・`azres`）。
- `MASK_KEY` と対応表は機密として扱う。

## ライブラリ

```go
import "github.com/ingktds/fuseji"

masker, err := fuseji.NewMasker(key)
if err != nil {
	return err
}
masker.SetInternalDomains([]string{"corp.example.com"}) // 指定しないと、社内ドメインは伏せない
masked, err := masker.Mask(text)
```

## 開発

VS Code の「Dev Containers: Reopen in Container」で、Go と golangci-lint が入った開発環境を起動できる。

```sh
gofmt -l . && golangci-lint run ./... && go test -race ./...
d=$(mktemp -d) && MASKDATA_COVERDIR=$d go test -count=1 ./... && go tool covdata percent -i=$d  # カバレッジ
```

## ライセンス

[Apache-2.0](LICENSE)
