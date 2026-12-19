// このテストは docs/specs/test-spec-masker.md に基づく。
//
// 期待値は仕様書だけを根拠にしている。テストが落ちても期待値を実装に合わせて
// 変えないこと（仕様書の第8節）。データはすべて架空のもの。
//
// CLI をビルドして外から確かめる。環境変数:
//   - MASKDATA_BIN: ビルドせず、指定した実行ファイルを使う
//   - MASKDATA_COVERDIR: カバレッジ計測付きでビルドし、結果をここに出す
package main_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	masking "github.com/ingktds/fuseji"
)

const (
	testKey  = "test-key-fictional-7f31"
	otherKey = "test-key-fictional-9c02"
	domains  = "corp.example.com"
)

var binary string

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	if binary = os.Getenv("MASKDATA_BIN"); binary != "" {
		return m.Run()
	}
	dir, err := os.MkdirTemp("", "maskdata-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	binary = filepath.Join(dir, "maskdata")
	args := []string{"build", "-o", binary}
	if os.Getenv("MASKDATA_COVERDIR") != "" {
		args = append(args, "-cover", "-coverpkg=github.com/ingktds/fuseji/...")
	}
	args = append(args, "github.com/ingktds/fuseji/cmd/fuseji")
	if out, err := exec.Command("go", args...).CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n%s", err, out)
		return 1
	}
	return m.Run()
}

// ---- 実行の補助 ----

type options struct {
	key     string // 空なら MASK_KEY を設定しない
	domains string // 空なら -internal-domains を付けない
	known   string // 一覧の内容。空なら -known-values を付けない
	noMap   bool
}

func defaults() options { return options{key: testKey, domains: domains} }

type result struct {
	code           int
	stdout, stderr string
	out, mapping   string
	hasOut, hasMap bool
	dir            string
}

// ファイルの配置はルール文書に従う。入力と一覧は credential-input/、
// 出力と対応表は credential-output/（いずれもテストごとの一時ディレクトリ内）。
const (
	inFile      = "credential-input/in.log"
	knownFile   = "credential-input/known.csv"
	missingLog  = "credential-input/missing.log"
	missingList = "credential-input/missing.csv"
	outFile     = "credential-output/out.log"
	mapFile     = "credential-output/map.tsv"
)

func workDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"credential-input", "credential-output"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

func execute(t *testing.T, dir string, key string, args ...string) result {
	t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Dir = dir
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "MASK_KEY=") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	if key != "" {
		cmd.Env = append(cmd.Env, "MASK_KEY="+key)
	}
	if d := os.Getenv("MASKDATA_COVERDIR"); d != "" {
		cmd.Env = append(cmd.Env, "GOCOVERDIR="+d)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	r := result{code: cmd.ProcessState.ExitCode(), stdout: stdout.String(), stderr: stderr.String(), dir: dir}
	r.out, r.hasOut = read(t, filepath.Join(dir, outFile))
	r.mapping, r.hasMap = read(t, filepath.Join(dir, mapFile))
	return r
}

func maskWith(t *testing.T, input string, o options) result {
	t.Helper()
	dir := workDir(t)
	write(t, filepath.Join(dir, inFile), input)
	args := []string{"-in", inFile, "-out", outFile}
	if !o.noMap {
		args = append(args, "-map", mapFile)
	}
	if o.domains != "" {
		args = append(args, "-internal-domains", o.domains)
	}
	if o.known != "" {
		write(t, filepath.Join(dir, knownFile), o.known)
		args = append(args, "-known-values", knownFile)
	}
	return execute(t, dir, o.key, args...)
}

// mustMask は正常終了を要求する。
func mustMask(t *testing.T, input string, o options) result {
	t.Helper()
	r := maskWith(t, input, o)
	if r.code != 0 || !r.hasOut {
		t.Fatalf("正常終了しない\n入力: %s\n終了コード: %d, 出力ファイル: %v\nstderr: %s", clip(input), r.code, r.hasOut, r.stderr)
	}
	return r
}

func clip(s string) string {
	if len(s) > 600 {
		return fmt.Sprintf("%q…（全%dバイト）", s[:600], len(s))
	}
	return fmt.Sprintf("%q", s)
}

// ---- 期待値の照合 ----

var placeholder = regexp.MustCompile(`\{(ip|host|azres|azid)_([A-Z])\}`)

// match は期待値の {ip_A} などを仮名として照合する。
// 同じ記号は同じ仮名、違う記号は違う仮名でなければならない。
func match(want, got string) (map[string]string, error) {
	var pattern strings.Builder
	var labels []string
	pattern.WriteString(`\A`)
	last := 0
	for _, m := range placeholder.FindAllStringSubmatchIndex(want, -1) {
		pattern.WriteString(regexp.QuoteMeta(want[last:m[0]]))
		pattern.WriteString("(" + want[m[2]:m[3]] + "_[0-9A-Za-z]{8})")
		labels = append(labels, want[m[0]+1:m[1]-1])
		last = m[1]
	}
	pattern.WriteString(regexp.QuoteMeta(want[last:]) + `\z`)
	groups := regexp.MustCompile(pattern.String()).FindStringSubmatch(got)
	if groups == nil {
		return nil, errors.New("出力が期待の形と一致しない")
	}
	tokens := map[string]string{}
	owner := map[string]string{}
	for i, label := range labels {
		token := groups[i+1]
		if prev, ok := tokens[label]; ok && prev != token {
			return nil, fmt.Errorf("%s の仮名が一致しない: %s と %s", label, prev, token)
		}
		if prev, ok := owner[token]; ok && prev != label {
			return nil, fmt.Errorf("%s と %s が同じ仮名 %s", prev, label, token)
		}
		tokens[label], owner[token] = token, label
	}
	return tokens, nil
}

func expect(t *testing.T, input, want string, o options) (result, map[string]string) {
	t.Helper()
	r := mustMask(t, input, o)
	tokens, err := match(want, r.out)
	if err != nil {
		t.Errorf("%v\n入力:   %s\n期待値: %s\n実際:   %s", err, clip(input), clip(want), clip(r.out))
	}
	return r, tokens
}

func absent(t *testing.T, where, s string, values ...string) {
	t.Helper()
	for _, v := range values {
		if strings.Contains(s, v) {
			t.Errorf("%s に残ってはいけない値 %q がある: %s", where, v, clip(s))
		}
	}
}

func mustFail(t *testing.T, r result, mentions ...string) {
	t.Helper()
	if r.code == 0 {
		t.Errorf("終了コードが0（エラーで終了すべき）")
	}
	if r.hasOut {
		t.Errorf("出力ファイルが作られた: %s", clip(r.out))
	}
	if r.hasMap {
		t.Errorf("対応表が作られた")
	}
	message := r.stdout + r.stderr
	if strings.TrimSpace(message) == "" {
		t.Errorf("原因が表示されない")
	}
	for _, m := range mentions {
		if !strings.Contains(message, m) {
			t.Errorf("表示に %q がない: %q", m, message)
		}
	}
}

// ---- 第4節: 入出力の例 ----

const (
	subscriptionID = "00000000-1111-2222-3333-444444444444"
	resourceID     = "/subscriptions/" + subscriptionID + "/resourceGroups/rg-sample/providers/Microsoft.Storage/storageAccounts/stsample001"
)

func TestSection4Examples(t *testing.T) {
	cases := []struct{ id, in, want, known string }{
		{id: "EX-01", in: "password=Dummy-Passw0rd!", want: "password=[REDACTED]"},
		{id: "EX-02", in: "api_key=dummy-key-0123456789", want: "api_key=[REDACTED]"},
		{id: "EX-03", in: "氏名: 山田太郎 メール: taro@example.org 電話: 090-0000-0000", want: "氏名: <NAME> メール: <EMAIL> 電話: <PHONE>"},
		{id: "EX-04", in: "山田太郎さんから問い合わせがあった", want: "<NAME>さんから問い合わせがあった", known: "name,山田太郎\n"},
		{id: "EX-05", in: "住所: 東京都架空区見本町1-2-3", want: "住所: <ADDRESS>"},
		{id: "EX-06", in: "カード番号: 4111 1111 1111 1111\n口座番号: 0000000", want: "カード番号: <CARD_NUMBER>\n口座番号: <ACCOUNT_NUMBER>"},
		{id: "EX-07", in: "マイナンバー: 123456789018\n旅券番号: XX0000000", want: "マイナンバー: <MYNUMBER>\n旅券番号: <ID_NUMBER>"},
		{id: "EX-08", in: "病歴: 架空の病名A\n診断=架空の病名B", want: "病歴: <SENSITIVE>\n診断=<SENSITIVE>"},
		{id: "EX-09", in: "氏名,健康診断結果\n山田太郎,要再検査", want: "氏名,健康診断結果\n<NAME>,<SENSITIVE>"},
		{id: "EX-10", in: "開始\n社外秘 次期計画のメモ\n終了", want: "開始\n[REDACTED CONFIDENTIAL]\n終了"},
		{id: "EX-11",
			in:   "2026-01-02T03:04:05Z 203.0.113.10 から接続\n2026-01-02T03:04:09Z 198.51.100.7 から接続\n2026-01-02T03:05:00Z 203.0.113.10 が切断",
			want: "2026-01-02T03:04:05Z {ip_A} から接続\n2026-01-02T03:04:09Z {ip_B} から接続\n2026-01-02T03:05:00Z {ip_A} が切断"},
		{id: "EX-12", in: "host=web01 dest=db01.corp.example.com", want: "host={host_A} dest={host_B}"},
		{id: "EX-13", in: "login.microsoftonline.com と attacker.example.net に接続", want: "login.microsoftonline.com と attacker.example.net に接続"},
		{id: "EX-14",
			in:   resourceID + "\nhttps://stsample001.blob.core.windows.net/",
			want: "/subscriptions/{azid_A}/resourceGroups/{azres_A}/providers/Microsoft.Storage/storageAccounts/{azres_B}\nhttps://{azres_B}.blob.core.windows.net/"},
		{id: "EX-15",
			in:   "tenantId: aaaaaaaa-0000-0000-0000-000000000001\nclientId: bbbbbbbb-0000-0000-0000-000000000002\nobjectId: cccccccc-0000-0000-0000-000000000003",
			want: "tenantId: {azid_A}\nclientId: {azid_B}\nobjectId: {azid_C}"},
		{id: "EX-16", in: "宗教に関する本を1冊購入", want: "宗教に関する本を1冊購入"},
		{id: "EX-17", in: "web01でエラーが発生した\nhost=web01", want: "{host_A}でエラーが発生した\nhost={host_A}"},
		{id: "EX-18", in: "web01から stsample001 の設定を変更した", want: "{host_A}から {azres_A} の設定を変更した", known: "host,web01\nazres,stsample001\n"},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			o := defaults()
			o.known = c.known
			expect(t, c.in, c.want, o)
		})
	}
}

// ---- 第3節: 不変条件 ----

func TestINV01Credentials(t *testing.T) {
	cases := []struct {
		name, in string
		secrets  []string
	}{
		{"Authorization", "Authorization: Bearer dummyTokenAbc123XyzQrs456", []string{"dummyTokenAbc123XyzQrs456"}},
		{"token", "token=dummytok-ZZ91827364", []string{"dummytok", "ZZ91827364"}},
		{"Cookie", "Cookie: session=dummycookie5566778899", []string{"dummycookie5566778899"}},
		{"DB接続文字列", "postgres://dbuser:Dummy-DbPass-42@192.0.2.5:5432/appdb", []string{"Dummy-DbPass-42"}},
		{"接続文字列", "Server=tcp:192.0.2.5;User ID=dbuser;Password=Dummy-SqlPass-77;", []string{"Dummy-SqlPass-77"}},
		{"秘密鍵", "-----BEGIN PRIVATE KEY-----\nZHVtbXlrZXlsaW5lb25lAAAA\nZHVtbXlrZXlsaW5ldHdvBBBB\n-----END PRIVATE KEY-----", []string{"ZHVtbXlrZXlsaW5lb25l", "ZHVtbXlrZXlsaW5ldHdv"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := mustMask(t, c.in, defaults())
			absent(t, "出力", r.out, c.secrets...)
			if got, want := strings.Count(r.out, "\n"), strings.Count(c.in, "\n"); got != want {
				t.Errorf("INV-13: 改行の数 %d, 期待値 %d\n入力: %q\n実際: %q", got, want, c.in, r.out)
			}
			if !strings.Contains(r.out, "[REDACTED]") {
				t.Errorf("[REDACTED] がない\n入力: %q\n実際: %q", c.in, r.out)
			}
		})
	}
}

func TestINV02ShapesWithoutClue(t *testing.T) {
	in := "taro@example.org と 090-0000-0000 と 4111 1111 1111 1111 を確認"
	expect(t, in, "<EMAIL> と <PHONE> と <CARD_NUMBER> を確認", defaults())
}

func TestINV03OtherIdentificationCodes(t *testing.T) {
	expect(t, "運転免許証番号: 000000000000\n基礎年金番号: 0000-000000",
		"運転免許証番号: <ID_NUMBER>\n基礎年金番号: <ID_NUMBER>", defaults())
}

func TestINV04CSVAndEquals(t *testing.T) {
	expect(t, "健康診断結果=架空の所見C", "健康診断結果=<SENSITIVE>", defaults())
}

func TestINV06ConfidentialMarks(t *testing.T) {
	for _, mark := range []string{"社外秘", "極秘", "CONFIDENTIAL"} {
		t.Run(mark, func(t *testing.T) {
			expect(t, "前\n架空計画アルファ "+mark+" 架空数値9999\n後", "前\n[REDACTED CONFIDENTIAL]\n後", defaults())
		})
	}
}

func TestINV07SameAcrossRuns(t *testing.T) {
	_, a := expect(t, "from 203.0.113.10 host=web01", "from {ip_A} host={host_A}", defaults())
	// 別の入力でも、同じ値と同じ鍵なら同じ仮名。
	_, b := expect(t, "別の記録 host=web01\n再び 203.0.113.10", "別の記録 host={host_A}\n再び {ip_A}", defaults())
	for label, token := range a {
		if b[label] != token {
			t.Errorf("%s の仮名が実行ごとに異なる: %q と %q", label, token, b[label])
		}
	}
}

func TestINV09DistinctValuesDistinctTokens(t *testing.T) {
	var in strings.Builder
	for _, prefix := range []string{"192.0.2", "198.51.100", "203.0.113"} {
		for i := 1; i < 255; i++ {
			fmt.Fprintf(&in, "%s.%d\n", prefix, i)
		}
	}
	r := mustMask(t, in.String(), defaults())
	seen := map[string]int{}
	for i, line := range strings.Split(strings.TrimSuffix(r.out, "\n"), "\n") {
		if !regexp.MustCompile(`\Aip_[0-9A-Za-z]{8}\z`).MatchString(line) {
			t.Fatalf("%d行目が仮名の形でない: %q", i+1, line)
		}
		if prev, ok := seen[line]; ok {
			t.Fatalf("%d行目と%d行目の異なる値が同じ仮名 %q", prev, i+1, line)
		}
		seen[line] = i + 1
	}
	if len(seen) != 3*254 {
		t.Errorf("仮名の数 %d, 期待値 %d", len(seen), 3*254)
	}
}

func TestINV10NewMaskerRejectsEmptyKey(t *testing.T) {
	for _, key := range [][]byte{nil, {}} {
		if _, err := masking.NewMasker(key); err == nil {
			t.Errorf("NewMasker(%#v) がエラーにならない", key)
		}
	}
}

func TestINV11KeyNeverShown(t *testing.T) {
	check := func(t *testing.T, r result) {
		t.Helper()
		absent(t, "出力", r.out, testKey)
		absent(t, "対応表", r.mapping, testKey)
		absent(t, "画面の表示", r.stdout+r.stderr, testKey)
	}
	t.Run("正常", func(t *testing.T) {
		check(t, mustMask(t, "from 203.0.113.10 host=web01", defaults()))
	})
	t.Run("エラー", func(t *testing.T) {
		o := defaults()
		o.domains = ""
		check(t, maskWith(t, "x", o))
	})
}

func TestINV12Mapping(t *testing.T) {
	originals := []string{"203.0.113.10", "db01.corp.example.com", subscriptionID, "rg-sample", "stsample001"}
	r := mustMask(t, "203.0.113.10 db01.corp.example.com "+resourceID, defaults())
	if !r.hasMap {
		t.Fatal("対応表がない")
	}
	tokens := regexp.MustCompile(`(?:ip|host|azres|azid)_[0-9A-Za-z]{8}`).FindAllString(r.out, -1)
	if len(tokens) != len(originals) {
		t.Errorf("出力の仮名の数 %d, 期待値 %d: %q", len(tokens), len(originals), r.out)
	}
	for _, token := range tokens {
		if !strings.Contains(r.mapping, token) {
			t.Errorf("仮名 %q が対応表にない", token)
		}
	}
	for _, o := range originals {
		if !strings.Contains(r.mapping, o) {
			t.Errorf("元の値 %q が対応表にない", o)
		}
	}
	absent(t, "出力", r.out, originals...)
}

func TestINV13LineBreaks(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"空行と末尾の改行": {"\n\npassword=Dummy-Passw0rd!\n\n", "\n\npassword=[REDACTED]\n\n"},
		"CRLF":     {"開始\r\n病歴: 架空の病名A\r\n終了\r\n", "開始\r\n病歴: <SENSITIVE>\r\n終了\r\n"},
		"末尾の改行なし":  {"a\nb", "a\nb"},
	} {
		t.Run(name, func(t *testing.T) { expect(t, c.in, c.want, defaults()) })
	}
}

// 推奨。
func TestINV14Timestamps(t *testing.T) {
	in := "2026-01-02 03:04:05 開始\n2026-01-02T03:04:05.123+09:00 継続\n[02/Jan/2026:03:04:05 +0900] 終了\n"
	expect(t, in, in, defaults())
}

func TestINV15BareInternalDomain(t *testing.T) {
	expect(t, "corp.example.com と app.corp.example.com を参照", "{host_A} と {host_B} を参照", defaults())
}

func TestINV19SpreadsBothDirections(t *testing.T) {
	expect(t, "host=web01\nweb01を再起動", "host={host_A}\n{host_A}を再起動", defaults())
	expect(t, "stsample001を確認\n"+resourceID, "{azres_A}を確認\n/subscriptions/{azid_A}/resourceGroups/{azres_B}/providers/Microsoft.Storage/storageAccounts/{azres_A}", defaults())
}

// ---- 第5節: 境界値・異常系 ----

func TestEDGE01Empty(t *testing.T) {
	r := mustMask(t, "", defaults())
	if r.out != "" {
		t.Errorf("出力が空でない: %q", r.out)
	}
	if regexp.MustCompile(`(ip|host|azres|azid)_[0-9A-Za-z]{8}`).MatchString(r.mapping) {
		t.Errorf("対応表に項目がある: %q", r.mapping)
	}
}

func TestEDGE02LongLine(t *testing.T) {
	filler := strings.Repeat("ok ", 1<<20/6)
	// 引用符のない値は、次の「項目名=」の手前まで（INV-01）。
	in := filler + "password=Dummy-Passw0rd! next=" + filler + "203.0.113.10"
	expect(t, in, filler+"password=[REDACTED] next="+filler+"{ip_A}", defaults())
}

func TestEDGE03NotUTF8(t *testing.T) {
	// Shift_JIS の「氏名: 」に相当するバイト列。
	mustFail(t, maskWith(t, "\x8e\x81\x96\xbc: dummy\n", defaults()))
}

func TestEDGE04NoKey(t *testing.T) {
	// 未指定と空は、どちらも MASK_KEY がない状態と、空を設定した状態で確かめる。
	t.Run("未指定", func(t *testing.T) {
		o := defaults()
		o.key = ""
		mustFail(t, maskWith(t, "x", o), "MASK_KEY")
	})
	t.Run("空", func(t *testing.T) {
		t.Setenv("MASK_KEY", "")
		dir := workDir(t)
		write(t, filepath.Join(dir, inFile), "x")
		cmd := exec.Command(binary, "-in", inFile, "-out", outFile, "-internal-domains", domains)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "MASK_KEY=")
		if d := os.Getenv("MASKDATA_COVERDIR"); d != "" {
			cmd.Env = append(cmd.Env, "GOCOVERDIR="+d)
		}
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Error("エラーで終了しない")
		}
		if _, ok := read(t, filepath.Join(dir, outFile)); ok {
			t.Error("出力ファイルが作られた")
		}
		if !strings.Contains(string(out), "MASK_KEY") {
			t.Errorf("表示に MASK_KEY がない: %q", out)
		}
	})
}

func TestEDGE06NoInternalDomains(t *testing.T) {
	t.Run("未指定", func(t *testing.T) {
		o := defaults()
		o.domains = ""
		mustFail(t, maskWith(t, "x", o), "-internal-domains")
	})
	t.Run("空", func(t *testing.T) {
		dir := workDir(t)
		write(t, filepath.Join(dir, inFile), "x")
		mustFail(t, execute(t, dir, testKey, "-in", inFile, "-out", outFile, "-map", mapFile, "-internal-domains", ""), "-internal-domains")
	})
}

func TestEDGE07MissingInOrOut(t *testing.T) {
	for name, args := range map[string][]string{
		"inなし":  {"-out", outFile, "-map", mapFile, "-internal-domains", domains},
		"outなし": {"-in", inFile, "-map", mapFile, "-internal-domains", domains},
	} {
		t.Run(name, func(t *testing.T) {
			dir := workDir(t)
			write(t, filepath.Join(dir, inFile), "x")
			mustFail(t, execute(t, dir, testKey, args...), "-in", "-out")
		})
	}
}

func TestEDGE08NoInputFile(t *testing.T) {
	r := execute(t, workDir(t), testKey, "-in", missingLog, "-out", outFile, "-map", mapFile, "-internal-domains", domains)
	mustFail(t, r, missingLog)
}

func TestEDGE09NoMap(t *testing.T) {
	o := defaults()
	o.noMap = true
	r := mustMask(t, "from 203.0.113.10", o)
	var names []string
	err := filepath.WalkDir(r.dir, func(path string, e os.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			rel, _ := filepath.Rel(r.dir, path)
			names = append(names, filepath.ToSlash(rel))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(names, ","), inFile+","+outFile; got != want {
		t.Errorf("ファイル %s, 期待値 %s", got, want)
	}
}

func TestEDGE10LookalikeDomains(t *testing.T) {
	in := "evilcorp.example.com と corp.example.com.attacker.example.net に接続"
	expect(t, in, in, defaults())
}

func TestEDGE11MultipleDomains(t *testing.T) {
	o := defaults()
	o.domains = "corp.example.com,corp.example.org"
	expect(t, "corp.example.com a.corp.example.com corp.example.org b.corp.example.org",
		"{host_A} {host_B} {host_C} {host_D}", o)
}

const rerunInput = "203.0.113.10 host=web01 password=Dummy-Passw0rd!\n" + resourceID + "\n"

const rerunWant = "{ip_A} host={host_A} password=[REDACTED]\n/subscriptions/{azid_A}/resourceGroups/{azres_A}/providers/Microsoft.Storage/storageAccounts/{azres_B}\n"

func TestEDGE12SameKeySameResult(t *testing.T) {
	first, _ := expect(t, rerunInput, rerunWant, defaults())
	second := mustMask(t, rerunInput, defaults())
	if first.out != second.out {
		t.Errorf("出力が異なる\n1回目: %q\n2回目: %q", first.out, second.out)
	}
	if first.mapping != second.mapping {
		t.Errorf("対応表が異なる\n1回目: %q\n2回目: %q", first.mapping, second.mapping)
	}
}

func TestEDGE13DifferentKey(t *testing.T) {
	_, a := expect(t, rerunInput, rerunWant, defaults())
	o := defaults()
	o.key = otherKey
	// 同じ期待の形に一致することで、仮名以外が同じであることを確かめる。
	_, b := expect(t, rerunInput, rerunWant, o)
	for label, token := range a {
		if b[label] == token {
			t.Errorf("%s の仮名が鍵を変えても同じ: %q", label, token)
		}
	}
}

func TestEDGE14NoKnownValues(t *testing.T) {
	expect(t, "氏名: 山田太郎 host=web01", "氏名: <NAME> host={host_A}", defaults())
}

func TestEDGE15MissingKnownValuesFile(t *testing.T) {
	dir := workDir(t)
	write(t, filepath.Join(dir, inFile), "x")
	r := execute(t, dir, testKey, "-in", inFile, "-out", outFile, "-map", mapFile,
		"-internal-domains", domains, "-known-values", missingList)
	mustFail(t, r, missingList)
}

func TestINV01QuotedCredentials(t *testing.T) {
	for name, c := range map[string]struct {
		in      string
		secrets []string
	}{
		"二重引用符":        {`password="Dummy pass phrase"`, []string{"Dummy", "phrase"}},
		"JSON":         {`{"password": "Dummy,pa;ss&word"}`, []string{"Dummy", "pa;ss", "&word"}},
		"閉じていない引用符":    {`password='Dummy unterminated secret`, []string{"Dummy", "unterminated", "secret"}},
		"接続文字列の引用符":    {`Password="Dummy;Sql Pass";Server=x`, []string{"Dummy", "Sql Pass"}},
		"閉じていない秘密鍵":    {"-----BEGIN PRIVATE KEY-----\nZHVtbXlBQUFB\nZHVtbXlCQkJC", []string{"ZHVtbXlBQUFB", "ZHVtbXlCQkJC"}},
		"秘密鍵と同じ行に続く内容": {"-----BEGIN PRIVATE KEY-----ZHVtbXlBQUFB-----END PRIVATE KEY----- password=Dummy-Passw0rd!", []string{"ZHVtbXlBQUFB", "Dummy-Passw0rd"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := mustMask(t, c.in, defaults())
			absent(t, "出力", r.out, c.secrets...)
			if !strings.Contains(r.out, "[REDACTED]") {
				t.Errorf("[REDACTED] がない: %q", r.out)
			}
			if got, want := strings.Count(r.out, "\n"), strings.Count(c.in, "\n"); got != want {
				t.Errorf("INV-13: 改行の数 %d, 期待値 %d", got, want)
			}
		})
	}
}

func TestINV02QuotedCSV(t *testing.T) {
	expect(t, "氏名,備考,健康診断結果\n\"架空,太郎\",x,要再検査", "氏名,備考,健康診断結果\n\"<NAME>\",x,<SENSITIVE>", defaults())
}

func TestINV05IPv6(t *testing.T) {
	expect(t, "2001:db8::1 から接続\n2001:db8::2 から接続\n2001:db8::1 が切断",
		"{ip_A} から接続\n{ip_B} から接続\n{ip_A} が切断", defaults())
}

func TestINV13MaskText(t *testing.T) {
	m, err := masking.NewMasker([]byte(testKey))
	if err != nil {
		t.Fatal(err)
	}
	got := m.MaskText("前\npassword=Dummy-Passw0rd!\n後\n")
	if want := "前\npassword=[REDACTED]\n後\n"; got != want {
		t.Errorf("MaskText: 期待値 %q, 実際 %q", want, got)
	}
}

func TestINV20MyNumberWithoutClue(t *testing.T) {
	expect(t, "123456789018 と 987654321093 を受領", "<MYNUMBER> と <MYNUMBER> を受領", defaults())
	// 検査用数字が合わないもの。
	expect(t, "123456789012 を受領", "123456789012 を受領", defaults())
}

func TestEDGE16OutsideDirectories(t *testing.T) {
	const original = "架空の既存の内容"
	for name, c := range map[string]struct{ option, path string }{
		"in":           {"-in", "outside.log"},
		"known-values": {"-known-values", "outside.csv"},
		"out":          {"-out", "outside.log"},
		"map":          {"-map", "outside.tsv"},
		"outの親参照":      {"-out", "credential-output/../escape.log"},
		"mapの親参照":      {"-map", "credential-output/../escape.tsv"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := workDir(t)
			write(t, filepath.Join(dir, inFile), "x")
			write(t, filepath.Join(dir, c.path), original)
			paths := map[string]string{"-in": inFile, "-out": outFile, "-map": mapFile, "-internal-domains": domains}
			paths[c.option] = c.path
			var args []string
			for option, value := range paths {
				args = append(args, option, value)
			}
			mustFail(t, execute(t, dir, testKey, args...), c.option)
			if got, _ := read(t, filepath.Join(dir, c.path)); got != original {
				t.Errorf("指定先が変わった: %q", got)
			}
		})
	}
}

func TestEDGE17SameOutAndMap(t *testing.T) {
	dir := workDir(t)
	write(t, filepath.Join(dir, inFile), "x")
	mustFail(t, execute(t, dir, testKey, "-in", inFile, "-out", outFile, "-map", outFile, "-internal-domains", domains))
}

func TestEDGE18MalformedKnownValues(t *testing.T) {
	for name, list := range map[string]string{
		"区切りがない": "web01\n",
		"未知の種類":  "other,web01\n",
		"値が空":    "host,\n",
	} {
		t.Run(name, func(t *testing.T) {
			o := defaults()
			o.known = list
			mustFail(t, maskWith(t, "x", o))
		})
	}
}

func TestEDGE19WriteFailure(t *testing.T) {
	for name, c := range map[string]struct{ out, mapping string }{
		"出力先がない":   {"credential-output/none/out.log", mapFile},
		"対応表の先がない": {outFile, "credential-output/none/map.tsv"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := workDir(t)
			write(t, filepath.Join(dir, inFile), "from 203.0.113.10")
			mustFail(t, execute(t, dir, testKey, "-in", inFile, "-out", c.out, "-map", c.mapping, "-internal-domains", domains))
			left, err := os.ReadDir(filepath.Join(dir, "credential-output"))
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range left {
				t.Errorf("ファイルが残った: %s", e.Name())
			}
		})
	}
}

func TestINV05IPFollowedByColon(t *testing.T) {
	expect(t, "203.0.113.10: 拒否\n203.0.113.10:8080 に接続", "{ip_A}: 拒否\n{ip_A}:8080 に接続", defaults())
}

func TestINV14CompactTimestamps(t *testing.T) {
	in := "開始 202601020304\n終了 20260102030405\n"
	expect(t, in, in, defaults())
}

// CSVの列名も項目名（手がかり）にあたる。
func TestINV15And17CSVColumns(t *testing.T) {
	expect(t, "host,tenantId\nweb01,aaaaaaaa-0000-0000-0000-000000000001\nweb01を確認",
		"host,tenantId\n{host_A},{azid_A}\n{host_A}を確認", defaults())
}

func TestINV02Birthdate(t *testing.T) {
	expect(t, "生年月日: 1990-01-02\n生年月日=1985年3月4日", "生年月日: <BIRTHDATE>\n生年月日=<BIRTHDATE>", defaults())
	expect(t, "氏名,生年月日\n山田太郎,1990/01/02", "氏名,生年月日\n<NAME>,<BIRTHDATE>", defaults())
}

func TestINV17GUIDWithoutClue(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"英字を含む": {"1f2e3d4c-5b6a-4788-9a0b-c1d2e3f4a5b6 を確認", "{azid_A} を確認"},
		"数字だけ":  {"11111111-2222-3333-4444-555555555555 を確認", "{azid_A} を確認"},
		"一貫性と区別": {
			"aaaaaaaa-0000-0000-0000-000000000001 aaaaaaaa-0000-0000-0000-000000000002 aaaaaaaa-0000-0000-0000-000000000001",
			"{azid_A} {azid_B} {azid_A}",
		},
		"セッションID": {"sessionId=1f2e3d4c-5b6a-4788-9a0b-c1d2e3f4a5b6", "sessionId={azid_A}"},
	} {
		t.Run(name, func(t *testing.T) { expect(t, c.in, c.want, defaults()) })
	}
}

func TestINV16PublicDomainIsNotAClue(t *testing.T) {
	const in = "https://stsample001.blob.core.windows.net/ と kv-sample.vault.azure.net に接続"
	t.Run("手がかりなし", func(t *testing.T) { expect(t, in, in, defaults()) })
	t.Run("一覧にある", func(t *testing.T) {
		o := defaults()
		o.known = "azres,stsample001\nazres,kv-sample\n"
		expect(t, in, "https://{azres_A}.blob.core.windows.net/ と {azres_B}.vault.azure.net に接続", o)
	})
}

var irregularRows = map[string]string{
	"末尾に余分なカンマ":  "山田太郎,要再検査,",
	"末尾に余分な列":    "山田太郎,要再検査,備考",
	"列が少ない":      "山田太郎,要再検査",
	"引用符が閉じていない": "\"山田太郎,要再検査,x",
}

func irregularCSV(name string) string {
	header := "氏名,健康診断結果"
	if name == "列が少ない" {
		header = "氏名,健康診断結果,備考"
	}
	return header + "\n" + irregularRows[name]
}

// EDGE-05 は、列数の違う行（EDGE-20）で起こせる。
func TestEDGE05And20IrregularCSVRow(t *testing.T) {
	for name := range irregularRows {
		t.Run(name, func(t *testing.T) {
			r := maskWith(t, irregularCSV(name), defaults())
			mustFail(t, r, "2行目")
			absent(t, "画面の表示", r.stdout+r.stderr, "山田太郎", "要再検査")
		})
	}
}

func TestEDGE20MaskText(t *testing.T) {
	for name := range irregularRows {
		t.Run(name, func(t *testing.T) {
			m, err := masking.NewMasker([]byte(testKey))
			if err != nil {
				t.Fatal(err)
			}
			got := m.MaskText(irregularCSV(name))
			absent(t, "MaskText の結果", got, "山田太郎", "要再検査")
			if strings.Count(got, "\n") != 1 {
				t.Errorf("改行の数が変わった: %q", got)
			}
		})
	}
}

func TestEDGE20TableEnds(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"空行":      {"氏名,健康診断結果\n山田太郎,要再検査\n\na,b,c", "氏名,健康診断結果\n<NAME>,<SENSITIVE>\n\na,b,c"},
		"カンマのない行": {"氏名,健康診断結果\n山田太郎,要再検査\n以上\na,b,c", "氏名,健康診断結果\n<NAME>,<SENSITIVE>\n以上\na,b,c"},
		"対象の列がない": {"a,b\n1,2,3", "a,b\n1,2,3"},
	} {
		t.Run(name, func(t *testing.T) { expect(t, c.in, c.want, defaults()) })
	}
}

func TestINV01UnquotedValueRange(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"行末まで":         {"password=Dummy pass phrase\n次の行", "password=[REDACTED]\n次の行"},
		"次の項目名の手前まで":   {"password=Dummy pass phrase user=x1", "password=[REDACTED] user=x1"},
		"URLのクエリは&まで":  {"GET /login?password=Dummy1&page=2", "GET /login?password=[REDACTED]&page=2"},
		"URLのクエリは空白まで": {"GET /login?password=Dummy1 200", "GET /login?password=[REDACTED] 200"},
	} {
		t.Run(name, func(t *testing.T) { expect(t, c.in, c.want, defaults()) })
	}
}

func TestINV19Separators(t *testing.T) {
	expect(t, "host=web01\nweb01_error.log と backup-web01 を確認",
		"host={host_A}\n{host_A}_error.log と backup-{host_A} を確認", defaults())
}

func TestINV19GenericWords(t *testing.T) {
	expect(t, "host=nginx\nnginx を再起動", "host={host_A}\nnginx を再起動", defaults())
	o := defaults()
	o.known = "host,nginx\n"
	expect(t, "nginx を再起動", "{host_A} を再起動", o)
}

// maskedAway は、正常に終了し、values が出力に残らないことを確かめる。
func maskedAway(t *testing.T, input string, values ...string) result {
	t.Helper()
	r := mustMask(t, input, defaults())
	absent(t, "出力", r.out, values...)
	if got, want := strings.Count(r.out, "\n"), strings.Count(input, "\n"); got != want {
		t.Errorf("INV-13: 改行の数 %d, 期待値 %d: %q", got, want, r.out)
	}
	return r
}

// ---- レビューで見つかった漏えい ----

func TestEDGE20UnclosedQuoteWithMatchingColumns(t *testing.T) {
	for name, in := range map[string]string{
		"複数行のセル":    "氏名,健康診断結果,メモ\n山田太郎,要再検査,\"1行目\n2行目\"\n佐藤花子,要精密検査,なし",
		"閉じていない引用符": "氏名,健康診断結果\n山田太郎,\"要再検査\n以上\n佐藤花子,要精密検査",
	} {
		t.Run(name, func(t *testing.T) {
			mustFail(t, maskWith(t, in, defaults()), "2行目")
		})
		t.Run(name+"/MaskText", func(t *testing.T) {
			m, err := masking.NewMasker([]byte(testKey))
			if err != nil {
				t.Fatal(err)
			}
			absent(t, "MaskText の結果", m.MaskText(in), "山田太郎", "要再検査", "佐藤花子", "要精密検査")
		})
	}
}

// 列がずれた行は、伏せる対象の列以外も含めて行全体を伏せる。
func TestEDGE20MaskTextRedactsWholeLine(t *testing.T) {
	m, err := masking.NewMasker([]byte(testKey))
	if err != nil {
		t.Fatal(err)
	}
	got := m.MaskText("氏名,健康診断結果\n山田太郎,要再検査,目印XYZ")
	absent(t, "MaskText の結果", got, "山田太郎", "要再検査", "目印XYZ")
}

func TestINV02_05_15_17NextToUnderscore(t *testing.T) {
	const guid = "abcdefab-abcd-abcd-abcd-abcdefabcdef"
	for name, c := range map[string]struct{ in, value string }{
		"INV-05 後ろ": {"203.0.113.10_access.log", "203.0.113.10"},
		"INV-05 前":  {"file=log_203.0.113.10", "203.0.113.10"},
		"INV-17 前":  {"sub_" + guid, guid},
		"INV-17 後ろ": {guid + "_audit", guid},
		"INV-17 数字": {"sub_" + subscriptionID, "00000000-1111-2222"},
		"INV-02 後ろ": {"090-0000-0000_memo", "090-0000-0000"},
		"INV-02 前":  {"tel_090-0000-0000", "090-0000-0000"},
		"INV-15・19": {"web01.corp.example.com_access.log", "web01.corp.example.com"},
	} {
		t.Run(name, func(t *testing.T) { maskedAway(t, c.in, c.value) })
	}
}

func TestINV01ValuesWithBracketsAndQuotes(t *testing.T) {
	for name, c := range map[string]struct {
		in      string
		secrets []string
	}{
		"山括弧":         {"password=<Dummy-Passw0rd>", []string{"Dummy-Passw0rd"}},
		"置換後の表記に続く文字": {"password=[REDACTED]tail99", []string{"tail99"}},
		"角括弧で始まる":     {"password=[Du]mmy-Passw0rd", []string{"mmy-Passw0rd"}},
		"波括弧で始まる":     {"password={Du}mmyPass", []string{"mmyPass"}},
		"引用符の後に続く文字":  {`password="Du"mmyPass`, []string{"mmyPass"}},
		"途中の引用符と空白":   {"api_key=Dum' myKey99", []string{"Dum'", "myKey99"}},
	} {
		t.Run(name, func(t *testing.T) { maskedAway(t, c.in, c.secrets...) })
	}
}

func TestINV02And04ValuesInAngleBrackets(t *testing.T) {
	maskedAway(t, "氏名,健康診断結果\n<山田太郎>,<要再検査>\n\n氏名: <佐藤花子>", "山田太郎", "要再検査", "佐藤花子")
}

// 列も引用符も正しいCSVなので、正常に終了して値が残らないことを求める。
func TestINV01_02_04SecretsInQuotedCSVCell(t *testing.T) {
	for name, in := range map[string]string{
		"Cookie": "メモ,氏名,健康診断結果\n\"Cookie: sid=dummy1\",山田太郎,要再検査",
		"接続文字列":  "メモ,氏名,健康診断結果\n\"connection_string=Server=x;Password=Dummy-SqlPass-77\",山田太郎,要再検査",
	} {
		t.Run(name, func(t *testing.T) {
			maskedAway(t, in, "dummy1", "Dummy-SqlPass-77", "山田太郎", "要再検査")
		})
	}
}

func TestINV19SpreadsIntoFileNames(t *testing.T) {
	maskedAway(t, "host=web01\nweb01.log.1 と web01.conf を確認", "web01")
}

// ---- ミューテーションテストで確認できていなかった漏えい箇所 ----

func TestINV11KeyInInput(t *testing.T) {
	r := maskedAway(t, "設定値は "+testKey+" です", testKey)
	absent(t, "対応表", r.mapping, testKey)
}

func TestINV01URLSignatureAndAccountKey(t *testing.T) {
	for name, c := range map[string]struct{ in, secret string }{
		"SASの署名":     {"https://stsample001.blob.core.windows.net/c/b?sv=2024-01-01&sig=DummySig%2Babc123%3D", "DummySig"},
		"AccountKey": {"DefaultEndpointsProtocol=https;AccountName=stsample001;AccountKey=RHVtbXlBY2NvdW50S2V5OTk=;", "RHVtbXlBY2NvdW50S2V5"},
	} {
		t.Run(name, func(t *testing.T) { maskedAway(t, c.in, c.secret) })
	}
}

func TestINV01CSVSecretColumns(t *testing.T) {
	expect(t, "user,password\nx1,Dummy-CsvPass9", "user,password\nx1,[REDACTED]", defaults())
	expect(t, "id,token\n1,dummytok-ZZ91827364", "id,token\n1,[REDACTED]", defaults())
}

func TestINV15And16CSVNameColumns(t *testing.T) {
	expect(t, "host,resourceGroup\nweb01,rg-sample", "host,resourceGroup\n{host_A},{azres_A}", defaults())
}

// 公開されている試験用のカード番号。
func TestINV02CardLengths(t *testing.T) {
	for name, number := range map[string]string{
		"13桁": "4222222222222",
		"14桁": "30569309025904",
		"15桁": "378282246310005",
		"16桁": "5555555555554444",
	} {
		t.Run(name, func(t *testing.T) {
			expect(t, "番号 "+number+" を確認", "番号 <CARD_NUMBER> を確認", defaults())
		})
	}
}

func TestINV05IPv6Forms(t *testing.T) {
	for name, c := range map[string]struct{ in, address string }{
		"省略なし":     {"2001:0db8:0000:0000:0000:0000:0000:0001 から接続", "2001:0db8"},
		"末尾を省略":    {"2001:db8:: から接続", "2001:db8"},
		"ループバック以外": {"::2001:db8 から接続", "2001:db8"},
		"IPv4の写像":  {"::ffff:192.0.2.1 から接続", "192.0.2.1"},
		"角括弧とポート":  {"[2001:db8::1]:443 に接続", "2001:db8"},
		"項目名の直後":   {"src=2001:db8::1", "2001:db8"},
		"文末の句点":    {"接続元は2001:db8::1。", "2001:db8"},
	} {
		t.Run(name, func(t *testing.T) { maskedAway(t, c.in, c.address) })
	}
}

// 検査用数字が0になる番号（11桁の部分の余りが1以下）。
func TestINV20CheckDigitZero(t *testing.T) {
	expect(t, "100000000030 を受領", "<MYNUMBER> を受領", defaults())
}

// `.` を区切りにしても、攻撃元のドメイン名は変えない。
func TestINV15And19AttackerDomainUnchanged(t *testing.T) {
	expect(t, "host=web01\nweb01.attacker.example.net に接続", "host={host_A}\nweb01.attacker.example.net に接続", defaults())
}

func TestINV04SystemFailureIsNotSensitive(t *testing.T) {
	for _, prefix := range []string{"システム", "本番", "通信", "ネットワーク", "サービス"} {
		t.Run(prefix, func(t *testing.T) {
			in := prefix + "障害: DBの停止\n" + prefix + "障害=応答の遅延"
			expect(t, in, in, defaults())
		})
	}
	t.Run("CSVの列", func(t *testing.T) {
		const in = "時間帯,システム障害\n午前,DBの停止"
		expect(t, in, in, defaults())
	})
	// 前に上の語が付かない「障害」は、心身の機能の障害として扱う。
	t.Run("心身の障害", func(t *testing.T) {
		expect(t, "障害: 架空の視覚の障害", "障害: <SENSITIVE>", defaults())
	})
}

// 1767323045008 は、カード番号の検査を通る13桁のエポックミリ秒（架空の時刻）。
func TestINV14EpochMilliseconds(t *testing.T) {
	const millis = "1767323045008"
	t.Run("手がかりなし", func(t *testing.T) {
		in := "ts=" + millis + " 開始\n" + millis + " 終了"
		expect(t, in, in, defaults())
	})
	t.Run("カード番号の項目名あり", func(t *testing.T) {
		expect(t, "カード番号: "+millis, "カード番号: <CARD_NUMBER>", defaults())
	})
}

// 引用符が閉じるまでの行は、カンマがなくても空行でも、表の中として扱う。
func TestEDGE20LinesInsideUnclosedQuote(t *testing.T) {
	const header = "氏名,健康診断結果\n"
	for name, rows := range map[string]string{
		"カンマのない行":    "山田太郎,\"要再検査\nカンマなし\n佐藤花子,要精密検査\"",
		"空行":         "山田太郎,\"要再検査\n\n佐藤花子,要精密検査\"",
		"開始行にカンマがない": "\"山田太郎\n佐藤花子,要精密検査",
	} {
		t.Run(name, func(t *testing.T) {
			mustFail(t, maskWith(t, header+rows, defaults()), "2行目")
			m, err := masking.NewMasker([]byte(testKey))
			if err != nil {
				t.Fatal(err)
			}
			absent(t, "MaskText の結果", m.MaskText(header+rows), "山田太郎", "要再検査", "佐藤花子", "要精密検査")
		})
	}
}

func TestEDGE21ExtraArguments(t *testing.T) {
	base := []string{"-in", inFile, "-out", outFile, "-map", mapFile}
	for name, extra := range map[string][]string{
		"カンマの後の空白": {"-internal-domains", "corp.example.com,", "corp.example.org"},
		"末尾の余分な引数": {"-internal-domains", domains, "extra"},
		"途中の余分な引数": {"extra", "-internal-domains", domains},
	} {
		t.Run(name, func(t *testing.T) {
			dir := workDir(t)
			write(t, filepath.Join(dir, inFile), "x")
			mustFail(t, execute(t, dir, testKey, append(append([]string{}, base...), extra...)...))
		})
	}
}
