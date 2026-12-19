// fuseji は credential-input/ のファイルをマスクして credential-output/ に出力する。
//
// 使い方:
//
//	MASK_KEY=<秘密の値> fuseji -in credential-input/x.log -out credential-output/x.masked.log [-map credential-output/x.map.tsv] \
//	  -internal-domains corp.example.com [-known-values credential-input/known.csv]
//
// 出力は検証が済むまで機密として扱うため、入力と出力の場所を機密ディレクトリに限定する。
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	masking "github.com/ingktds/fuseji"
)

const (
	inputDirectory  = "credential-input"
	outputDirectory = "credential-output"
	keyEnvironment  = "MASK_KEY"
	usage           = "使い方: fuseji -in <入力> -out <出力> [-map <対応表>] -internal-domains <ドメイン,ドメイン> [-known-values <一覧>]"
)

func main() {
	root, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "カレントディレクトリを取得できません: %v\n", err)
		os.Exit(1)
	}
	if err := run(os.Args[1:], os.Getenv, root); err != nil {
		fmt.Fprintf(os.Stderr, "fuseji: %v\n", err)
		os.Exit(1)
	}
}

type options struct {
	input   string
	output  string
	mapping string
	known   string
	domains []string
}

func run(args []string, getenv func(string) string, root string) error {
	opts, err := parseOptions(args, root)
	if err != nil {
		return err
	}

	masker, err := masking.NewMasker([]byte(getenv(keyEnvironment)))
	if err != nil {
		return err
	}

	masker.SetInternalDomains(opts.domains)
	if opts.known != "" {
		if err := addKnownValues(masker, opts.known); err != nil {
			return err
		}
	}

	text, err := readText(opts.input, "入力ファイル")
	if err != nil {
		return err
	}
	masked, err := masker.Mask(text)
	if err != nil {
		return fmt.Errorf("マスクに失敗したため、出力を作りません: %w", err)
	}

	files := []outputFile{{opts.output, masked}}
	if opts.mapping != "" {
		files = append(files, outputFile{opts.mapping, formatMapping(masker.Mapping())})
	}
	return writeFiles(files)
}

// readText は UTF-8 のテキストファイルを読む。
func readText(path, description string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s %s を読めません。パスと権限を確認してください: %w", description, path, err)
	}
	// NUL を含むものは UTF-16 やバイナリとみなす。
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", fmt.Errorf("%s %s の文字コードが UTF-8 ではありません。UTF-8 に変換してから指定してください", description, path)
	}
	return string(data), nil
}

// addKnownValues は「種類,値」を1行に1つ書いた一覧を読み込む。エラーに値は含めない。
func addKnownValues(masker *masking.Masker, path string) error {
	text, err := readText(path, "既知の値の一覧")
	if err != nil {
		return err
	}
	for i, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		kind, value, found := strings.Cut(line, ",")
		if !found {
			return fmt.Errorf("既知の値の一覧の%d行目が「種類,値」の形ではありません", i+1)
		}
		if err := masker.AddKnownValue(strings.TrimSpace(kind), strings.TrimSpace(value)); err != nil {
			return fmt.Errorf("既知の値の一覧の%d行目を読めません: %w", i+1, err)
		}
	}
	return nil
}

func parseOptions(args []string, root string) (options, error) {
	var in, out, mapping, domains, known string
	flags := flag.NewFlagSet("fuseji", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&in, "in", "", "マスク対象のファイル（credential-input/ 配下）")
	flags.StringVar(&out, "out", "", "マスク結果の出力先（credential-output/ 配下）")
	flags.StringVar(&mapping, "map", "", "仮名の対応表の出力先（credential-output/ 配下。省略可）")
	flags.StringVar(&domains, "internal-domains", "", "社内ドメイン（カンマ区切り）")
	flags.StringVar(&known, "known-values", "", "既知の値の一覧（credential-input/ 配下。省略可）")
	if err := flags.Parse(args); err != nil {
		return options{}, fmt.Errorf("オプションを解釈できません（%w）。%s", err, usage)
	}
	if flags.NArg() > 0 {
		return options{}, fmt.Errorf("解釈できない引数があります。カンマ区切りの値に空白を入れないでください。%s", usage)
	}
	if in == "" {
		return options{}, fmt.Errorf("-in が未指定です。%s/ 配下の入力ファイルを指定してください。%s", inputDirectory, usage)
	}
	if out == "" {
		return options{}, fmt.Errorf("-out が未指定です。%s/ 配下の出力先を指定してください。%s", outputDirectory, usage)
	}

	opts := options{domains: parseDomains(domains)}
	if len(opts.domains) == 0 {
		return options{}, fmt.Errorf("社内ドメインが未指定です。-internal-domains にカンマ区切りで指定してください（例: -internal-domains corp.example.com）")
	}
	var err error
	if opts.input, err = resolveUnder(root, inputDirectory, in, "-in"); err != nil {
		return options{}, err
	}
	if opts.output, err = resolveUnder(root, outputDirectory, out, "-out"); err != nil {
		return options{}, err
	}
	if mapping != "" {
		if opts.mapping, err = resolveUnder(root, outputDirectory, mapping, "-map"); err != nil {
			return options{}, err
		}
		if opts.mapping == opts.output {
			return options{}, fmt.Errorf("-out と -map には別のファイルを指定してください")
		}
	}
	if known != "" {
		if opts.known, err = resolveUnder(root, inputDirectory, known, "-known-values"); err != nil {
			return options{}, err
		}
	}
	return opts, nil
}

func parseDomains(list string) []string {
	var domains []string
	for _, domain := range strings.Split(list, ",") {
		domain = strings.Trim(strings.TrimPrefix(strings.TrimSpace(domain), "*"), ".")
		if domain != "" {
			domains = append(domains, domain)
		}
	}
	return domains
}

// resolveUnder は path を絶対パスに直し、root/directory 配下であることを確認する。
func resolveUnder(root, directory, path, option string) (string, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	path = filepath.Clean(path)
	allowed := filepath.Join(root, directory) + string(filepath.Separator)
	if !strings.HasPrefix(path, allowed) {
		return "", fmt.Errorf("%s に指定した %s は %s/ の外です。機密データの漏えいを防ぐため、%s/ 配下のパスを指定してください", option, path, directory, directory)
	}
	return path, nil
}

func formatMapping(entries []masking.MappingEntry) string {
	var builder strings.Builder
	for _, entry := range entries {
		builder.WriteString(entry.Original + "\t" + entry.Token + "\n")
	}
	return builder.String()
}

type outputFile struct {
	path    string
	content string
}

// writeFiles はすべてのファイルを書けたときだけ、出力先に置く。
func writeFiles(files []outputFile) (err error) {
	var temporary, placed []string
	defer func() {
		for _, path := range temporary {
			_ = os.Remove(path) // 名前を変えた後は存在しない。
		}
		if err != nil {
			for _, path := range placed {
				_ = os.Remove(path)
			}
		}
	}()
	fail := func(path string, cause error) error {
		return fmt.Errorf("ファイル %s を書けません。ディレクトリの存在と権限を確認してください: %w", path, cause)
	}
	for _, file := range files {
		// CreateTemp は権限 0600 でファイルを作る。
		handle, err := os.CreateTemp(filepath.Dir(file.path), ".fuseji-*")
		if err != nil {
			return fail(file.path, err)
		}
		temporary = append(temporary, handle.Name())
		_, writeErr := handle.WriteString(file.content)
		if err := errors.Join(writeErr, handle.Close()); err != nil {
			return fail(file.path, err)
		}
	}
	for i, file := range files {
		if err := os.Rename(temporary[i], file.path); err != nil {
			return fail(file.path, err)
		}
		placed = append(placed, file.path)
	}
	return nil
}
