// These tests are based on docs/specs/test-spec-masker.md.
//
// Expected values are based only on the spec. If a test fails, do not change the expected value
// to fit the implementation (section 8 of the spec). All data is fictional.
//
// The tests build the CLI and check it from the outside. Environment variables:
//   - MASKDATA_BIN: use this executable instead of building one
//   - MASKDATA_COVERDIR: build with coverage instrumentation and write the results here
package main_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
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
	if runtime.GOOS == "windows" {
		binary += ".exe" // Windows does not start a file without an executable extension
	}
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

// ---- Helpers for running the CLI ----

type options struct {
	key     string // if empty, MASK_KEY is not set
	domains string // if empty, -internal-domains is not passed
	known   string // contents of the list; if empty, -known-values is not passed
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

// Files are placed according to the masking guide: the input and the list in credential-input/,
// the output and the mapping in credential-output/ (both inside a temporary directory per test).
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

// mustMask requires the run to succeed.
func mustMask(t *testing.T, input string, o options) result {
	t.Helper()
	r := maskWith(t, input, o)
	if r.code != 0 || !r.hasOut {
		t.Fatalf("did not succeed\ninput: %s\nexit code: %d, output file: %v\nstderr: %s", clip(input), r.code, r.hasOut, r.stderr)
	}
	return r
}

func clip(s string) string {
	if len(s) > 600 {
		return fmt.Sprintf("%q… (%d bytes in total)", s[:600], len(s))
	}
	return fmt.Sprintf("%q", s)
}

// ---- Matching expected values ----

var placeholder = regexp.MustCompile(`\{(ip|host|azres|azid)_([A-Z])\}`)

// match matches placeholders such as {ip_A} in the expected value against pseudonyms.
// The same placeholder must be the same pseudonym, and different placeholders different ones.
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
		return nil, errors.New("output does not match the expected form")
	}
	tokens := map[string]string{}
	owner := map[string]string{}
	for i, label := range labels {
		token := groups[i+1]
		if prev, ok := tokens[label]; ok && prev != token {
			return nil, fmt.Errorf("pseudonyms for %s do not match: %s and %s", label, prev, token)
		}
		if prev, ok := owner[token]; ok && prev != label {
			return nil, fmt.Errorf("%s and %s have the same pseudonym %s", prev, label, token)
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
		t.Errorf("%v\ninput: %s\nwant:  %s\ngot:   %s", err, clip(input), clip(want), clip(r.out))
	}
	return r, tokens
}

// expectNames also checks that the mapping pairs exactly these names with their pseudonyms (INV-12).
// The names stand for the placeholders {host_A}, {host_B}, ... in this order.
func expectNames(t *testing.T, input, want string, o options, names []string) {
	t.Helper()
	r, tokens := expect(t, input, want, o)
	if tokens == nil {
		return // already reported
	}
	entries := map[string]bool{}
	for i, original := range names {
		entries[original+"\t"+tokens["host_"+string(rune('A'+i))]] = true
	}
	got := strings.Split(strings.TrimRight(r.mapping, "\r\n"), "\n")
	if len(got) != len(entries) {
		t.Errorf("mapping has %d entries, want %d\ninput: %s\nmapping: %q", len(got), len(entries), clip(input), r.mapping)
	}
	for _, line := range got {
		if !entries[strings.TrimRight(line, "\r")] {
			t.Errorf("unexpected mapping entry %q\ninput: %s", line, clip(input))
		}
	}
}

func absent(t *testing.T, where, s string, values ...string) {
	t.Helper()
	for _, v := range values {
		if strings.Contains(s, v) {
			t.Errorf("%s contains value %q, which must not remain: %s", where, v, clip(s))
		}
	}
}

func mustFail(t *testing.T, r result, mentions ...string) {
	t.Helper()
	if r.code == 0 {
		t.Errorf("exit code is 0 (should fail)")
	}
	if r.hasOut {
		t.Errorf("output file was created: %s", clip(r.out))
	}
	if r.hasMap {
		t.Errorf("mapping was created")
	}
	message := r.stdout + r.stderr
	if strings.TrimSpace(message) == "" {
		t.Errorf("no cause was shown")
	}
	for _, m := range mentions {
		if !strings.Contains(message, m) {
			t.Errorf("message does not mention %q: %q", m, message)
		}
	}
}

// ---- Section 4: input and output examples ----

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

// ---- Section 3: invariants ----

func TestINV01Credentials(t *testing.T) {
	cases := []struct {
		name, in string
		secrets  []string
	}{
		{"Authorization", "Authorization: Bearer dummyTokenAbc123XyzQrs456", []string{"dummyTokenAbc123XyzQrs456"}},
		{"token", "token=dummytok-ZZ91827364", []string{"dummytok", "ZZ91827364"}},
		{"Cookie", "Cookie: session=dummycookie5566778899", []string{"dummycookie5566778899"}},
		{"database URL", "postgres://dbuser:Dummy-DbPass-42@192.0.2.5:5432/appdb", []string{"Dummy-DbPass-42"}},
		{"connection string", "Server=tcp:192.0.2.5;User ID=dbuser;Password=Dummy-SqlPass-77;", []string{"Dummy-SqlPass-77"}},
		{"private key", "-----BEGIN PRIVATE KEY-----\nZHVtbXlrZXlsaW5lb25lAAAA\nZHVtbXlrZXlsaW5ldHdvBBBB\n-----END PRIVATE KEY-----", []string{"ZHVtbXlrZXlsaW5lb25l", "ZHVtbXlrZXlsaW5ldHdv"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := mustMask(t, c.in, defaults())
			absent(t, "output", r.out, c.secrets...)
			if got, want := strings.Count(r.out, "\n"), strings.Count(c.in, "\n"); got != want {
				t.Errorf("INV-13: got %d line breaks, want %d\ninput: %q\ngot: %q", got, want, c.in, r.out)
			}
			if !strings.Contains(r.out, "[REDACTED]") {
				t.Errorf("no [REDACTED]\ninput: %q\ngot: %q", c.in, r.out)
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
	// Same value and same key give the same pseudonym, even in a different input.
	_, b := expect(t, "別の記録 host=web01\n再び 203.0.113.10", "別の記録 host={host_A}\n再び {ip_A}", defaults())
	for label, token := range a {
		if b[label] != token {
			t.Errorf("pseudonym for %s differs between runs: %q and %q", label, token, b[label])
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
			t.Fatalf("line %d is not in the form of a pseudonym: %q", i+1, line)
		}
		if prev, ok := seen[line]; ok {
			t.Fatalf("different values on lines %d and %d have the same pseudonym %q", prev, i+1, line)
		}
		seen[line] = i + 1
	}
	if len(seen) != 3*254 {
		t.Errorf("got %d pseudonyms, want %d", len(seen), 3*254)
	}
}

func TestINV10NewMaskerRejectsEmptyKey(t *testing.T) {
	for _, key := range [][]byte{nil, {}} {
		if _, err := masking.NewMasker(key); err == nil {
			t.Errorf("NewMasker(%#v) did not return an error", key)
		}
	}
}

func TestINV11KeyNeverShown(t *testing.T) {
	check := func(t *testing.T, r result) {
		t.Helper()
		absent(t, "output", r.out, testKey)
		absent(t, "mapping", r.mapping, testKey)
		absent(t, "console output", r.stdout+r.stderr, testKey)
	}
	t.Run("success", func(t *testing.T) {
		check(t, mustMask(t, "from 203.0.113.10 host=web01", defaults()))
	})
	t.Run("error", func(t *testing.T) {
		o := defaults()
		o.domains = ""
		check(t, maskWith(t, "x", o))
	})
}

func TestINV12Mapping(t *testing.T) {
	originals := []string{"203.0.113.10", "db01.corp.example.com", subscriptionID, "rg-sample", "stsample001"}
	r := mustMask(t, "203.0.113.10 db01.corp.example.com "+resourceID, defaults())
	if !r.hasMap {
		t.Fatal("no mapping")
	}
	tokens := regexp.MustCompile(`(?:ip|host|azres|azid)_[0-9A-Za-z]{8}`).FindAllString(r.out, -1)
	if len(tokens) != len(originals) {
		t.Errorf("got %d pseudonyms in the output, want %d: %q", len(tokens), len(originals), r.out)
	}
	for _, token := range tokens {
		if !strings.Contains(r.mapping, token) {
			t.Errorf("pseudonym %q is not in the mapping", token)
		}
	}
	for _, o := range originals {
		if !strings.Contains(r.mapping, o) {
			t.Errorf("original value %q is not in the mapping", o)
		}
	}
	absent(t, "output", r.out, originals...)
}

func TestINV13LineBreaks(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"empty lines and trailing line break": {"\n\npassword=Dummy-Passw0rd!\n\n", "\n\npassword=[REDACTED]\n\n"},
		"CRLF":                                {"開始\r\n病歴: 架空の病名A\r\n終了\r\n", "開始\r\n病歴: <SENSITIVE>\r\n終了\r\n"},
		"no trailing line break":              {"a\nb", "a\nb"},
	} {
		t.Run(name, func(t *testing.T) { expect(t, c.in, c.want, defaults()) })
	}
}

// Recommended, not required.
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

// ---- Section 5: boundary and error cases ----

func TestEDGE01Empty(t *testing.T) {
	r := mustMask(t, "", defaults())
	if r.out != "" {
		t.Errorf("output is not empty: %q", r.out)
	}
	if regexp.MustCompile(`(ip|host|azres|azid)_[0-9A-Za-z]{8}`).MatchString(r.mapping) {
		t.Errorf("mapping has entries: %q", r.mapping)
	}
}

func TestEDGE02LongLine(t *testing.T) {
	filler := strings.Repeat("ok ", 1<<20/6)
	// An unquoted value ends before the next "key=" (INV-01).
	in := filler + "password=Dummy-Passw0rd! next=" + filler + "203.0.113.10"
	expect(t, in, filler+"password=[REDACTED] next="+filler+"{ip_A}", defaults())
}

func TestEDGE03NotUTF8(t *testing.T) {
	// The bytes of "氏名: " (name) in Shift_JIS.
	mustFail(t, maskWith(t, "\x8e\x81\x96\xbc: dummy\n", defaults()))
}

func TestEDGE04NoKey(t *testing.T) {
	// Check both cases: MASK_KEY not set at all, and set to an empty value.
	t.Run("not set", func(t *testing.T) {
		o := defaults()
		o.key = ""
		mustFail(t, maskWith(t, "x", o), "MASK_KEY")
	})
	t.Run("empty", func(t *testing.T) {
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
			t.Error("did not exit with an error")
		}
		if _, ok := read(t, filepath.Join(dir, outFile)); ok {
			t.Error("output file was created")
		}
		if !strings.Contains(string(out), "MASK_KEY") {
			t.Errorf("message does not mention MASK_KEY: %q", out)
		}
	})
}

func TestEDGE06NoInternalDomains(t *testing.T) {
	t.Run("not set", func(t *testing.T) {
		o := defaults()
		o.domains = ""
		mustFail(t, maskWith(t, "x", o), "-internal-domains")
	})
	t.Run("empty", func(t *testing.T) {
		dir := workDir(t)
		write(t, filepath.Join(dir, inFile), "x")
		mustFail(t, execute(t, dir, testKey, "-in", inFile, "-out", outFile, "-map", mapFile, "-internal-domains", ""), "-internal-domains")
	})
}

func TestEDGE07MissingInOrOut(t *testing.T) {
	for name, args := range map[string][]string{
		"no in":  {"-out", outFile, "-map", mapFile, "-internal-domains", domains},
		"no out": {"-in", inFile, "-map", mapFile, "-internal-domains", domains},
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
	mustFail(t, r, filepath.FromSlash(missingLog)) // shown with the separator of the OS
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
		t.Errorf("got files %s, want %s", got, want)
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
		t.Errorf("outputs differ\nfirst:  %q\nsecond: %q", first.out, second.out)
	}
	if first.mapping != second.mapping {
		t.Errorf("mappings differ\nfirst:  %q\nsecond: %q", first.mapping, second.mapping)
	}
}

func TestEDGE13DifferentKey(t *testing.T) {
	_, a := expect(t, rerunInput, rerunWant, defaults())
	o := defaults()
	o.key = otherKey
	// Matching the same expected form shows that everything except the pseudonyms is the same.
	_, b := expect(t, rerunInput, rerunWant, o)
	for label, token := range a {
		if b[label] == token {
			t.Errorf("pseudonym for %s is the same with a different key: %q", label, token)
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
	mustFail(t, r, filepath.FromSlash(missingList)) // shown with the separator of the OS
}

func TestINV01QuotedCredentials(t *testing.T) {
	for name, c := range map[string]struct {
		in      string
		secrets []string
	}{
		"double quotes":               {`password="Dummy pass phrase"`, []string{"Dummy", "phrase"}},
		"JSON":                        {`{"password": "Dummy,pa;ss&word"}`, []string{"Dummy", "pa;ss", "&word"}},
		"unclosed quote":              {`password='Dummy unterminated secret`, []string{"Dummy", "unterminated", "secret"}},
		"quotes in connection string": {`Password="Dummy;Sql Pass";Server=x`, []string{"Dummy", "Sql Pass"}},
		"unclosed private key":        {"-----BEGIN PRIVATE KEY-----\nZHVtbXlBQUFB\nZHVtbXlCQkJC", []string{"ZHVtbXlBQUFB", "ZHVtbXlCQkJC"}},
		"content after private key on the same line": {"-----BEGIN PRIVATE KEY-----ZHVtbXlBQUFB-----END PRIVATE KEY----- password=Dummy-Passw0rd!", []string{"ZHVtbXlBQUFB", "Dummy-Passw0rd"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := mustMask(t, c.in, defaults())
			absent(t, "output", r.out, c.secrets...)
			if !strings.Contains(r.out, "[REDACTED]") {
				t.Errorf("no [REDACTED]: %q", r.out)
			}
			if got, want := strings.Count(r.out, "\n"), strings.Count(c.in, "\n"); got != want {
				t.Errorf("INV-13: got %d line breaks, want %d", got, want)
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
		t.Errorf("MaskText: want %q, got %q", want, got)
	}
}

func TestINV20MyNumberWithoutClue(t *testing.T) {
	expect(t, "123456789018 と 987654321093 を受領", "<MYNUMBER> と <MYNUMBER> を受領", defaults())
	// The check digit does not match.
	expect(t, "123456789012 を受領", "123456789012 を受領", defaults())
}

func TestEDGE16OutsideDirectories(t *testing.T) {
	const original = "fictional existing content"
	for name, c := range map[string]struct{ option, path string }{
		"in":                      {"-in", "outside.log"},
		"known-values":            {"-known-values", "outside.csv"},
		"out":                     {"-out", "outside.log"},
		"map":                     {"-map", "outside.tsv"},
		"parent reference in out": {"-out", "credential-output/../escape.log"},
		"parent reference in map": {"-map", "credential-output/../escape.tsv"},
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
				t.Errorf("target file was changed: %q", got)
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
		"no separator": "web01\n",
		"unknown kind": "other,web01\n",
		"empty value":  "host,\n",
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
		"no output directory":  {"credential-output/none/out.log", mapFile},
		"no mapping directory": {outFile, "credential-output/none/map.tsv"},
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
				t.Errorf("file was left behind: %s", e.Name())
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

// CSV column names also count as keys (clues).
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
		"with letters": {"1f2e3d4c-5b6a-4788-9a0b-c1d2e3f4a5b6 を確認", "{azid_A} を確認"},
		"digits only":  {"11111111-2222-3333-4444-555555555555 を確認", "{azid_A} を確認"},
		"consistent and distinct": {
			"aaaaaaaa-0000-0000-0000-000000000001 aaaaaaaa-0000-0000-0000-000000000002 aaaaaaaa-0000-0000-0000-000000000001",
			"{azid_A} {azid_B} {azid_A}",
		},
		"session ID": {"sessionId=1f2e3d4c-5b6a-4788-9a0b-c1d2e3f4a5b6", "sessionId={azid_A}"},
	} {
		t.Run(name, func(t *testing.T) { expect(t, c.in, c.want, defaults()) })
	}
}

func TestINV16PublicDomainIsNotAClue(t *testing.T) {
	const in = "https://stsample001.blob.core.windows.net/ と kv-sample.vault.azure.net に接続"
	t.Run("no clue", func(t *testing.T) { expect(t, in, in, defaults()) })
	t.Run("in the list", func(t *testing.T) {
		o := defaults()
		o.known = "azres,stsample001\nazres,kv-sample\n"
		expect(t, in, "https://{azres_A}.blob.core.windows.net/ と {azres_B}.vault.azure.net に接続", o)
	})
}

var irregularRows = map[string]string{
	"extra trailing comma":  "山田太郎,要再検査,",
	"extra trailing column": "山田太郎,要再検査,備考",
	"too few columns":       "山田太郎,要再検査",
	"unclosed quote":        "\"山田太郎,要再検査,x",
}

func irregularCSV(name string) string {
	header := "氏名,健康診断結果"
	if name == "too few columns" {
		header = "氏名,健康診断結果,備考"
	}
	return header + "\n" + irregularRows[name]
}

// EDGE-05 can be triggered by a row with a different number of columns (EDGE-20).
func TestEDGE05And20IrregularCSVRow(t *testing.T) {
	for name := range irregularRows {
		t.Run(name, func(t *testing.T) {
			r := maskWith(t, irregularCSV(name), defaults())
			mustFail(t, r, "line 2")
			absent(t, "console output", r.stdout+r.stderr, "山田太郎", "要再検査")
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
			absent(t, "MaskText result", got, "山田太郎", "要再検査")
			if strings.Count(got, "\n") != 1 {
				t.Errorf("number of line breaks changed: %q", got)
			}
		})
	}
}

func TestEDGE20TableEnds(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"empty line":         {"氏名,健康診断結果\n山田太郎,要再検査\n\na,b,c", "氏名,健康診断結果\n<NAME>,<SENSITIVE>\n\na,b,c"},
		"line without comma": {"氏名,健康診断結果\n山田太郎,要再検査\n以上\na,b,c", "氏名,健康診断結果\n<NAME>,<SENSITIVE>\n以上\na,b,c"},
		"no target column":   {"a,b\n1,2,3", "a,b\n1,2,3"},
	} {
		t.Run(name, func(t *testing.T) { expect(t, c.in, c.want, defaults()) })
	}
}

func TestINV01UnquotedValueRange(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"to end of line":        {"password=Dummy pass phrase\n次の行", "password=[REDACTED]\n次の行"},
		"before next key":       {"password=Dummy pass phrase user=x1", "password=[REDACTED] user=x1"},
		"URL query up to &":     {"GET /login?password=Dummy1&page=2", "GET /login?password=[REDACTED]&page=2"},
		"URL query up to space": {"GET /login?password=Dummy1 200", "GET /login?password=[REDACTED] 200"},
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

// maskedAway checks that the run succeeds and that values do not remain in the output.
func maskedAway(t *testing.T, input string, values ...string) result {
	t.Helper()
	r := mustMask(t, input, defaults())
	absent(t, "output", r.out, values...)
	if got, want := strings.Count(r.out, "\n"), strings.Count(input, "\n"); got != want {
		t.Errorf("INV-13: got %d line breaks, want %d: %q", got, want, r.out)
	}
	return r
}

// ---- Leaks found in review ----

func TestEDGE20UnclosedQuoteWithMatchingColumns(t *testing.T) {
	for name, in := range map[string]string{
		"multi-line cell": "氏名,健康診断結果,メモ\n山田太郎,要再検査,\"1行目\n2行目\"\n佐藤花子,要精密検査,なし",
		"unclosed quote":  "氏名,健康診断結果\n山田太郎,\"要再検査\n以上\n佐藤花子,要精密検査",
	} {
		t.Run(name, func(t *testing.T) {
			mustFail(t, maskWith(t, in, defaults()), "line 2")
		})
		t.Run(name+"/MaskText", func(t *testing.T) {
			m, err := masking.NewMasker([]byte(testKey))
			if err != nil {
				t.Fatal(err)
			}
			absent(t, "MaskText result", m.MaskText(in), "山田太郎", "要再検査", "佐藤花子", "要精密検査")
		})
	}
}

// A misaligned row is redacted entirely, including columns that are not targets.
func TestEDGE20MaskTextRedactsWholeLine(t *testing.T) {
	m, err := masking.NewMasker([]byte(testKey))
	if err != nil {
		t.Fatal(err)
	}
	got := m.MaskText("氏名,健康診断結果\n山田太郎,要再検査,目印XYZ")
	absent(t, "MaskText result", got, "山田太郎", "要再検査", "目印XYZ")
}

func TestINV02_05_15_17NextToUnderscore(t *testing.T) {
	const guid = "abcdefab-abcd-abcd-abcd-abcdefabcdef"
	for name, c := range map[string]struct{ in, value string }{
		"INV-05 after":  {"203.0.113.10_access.log", "203.0.113.10"},
		"INV-05 before": {"file=log_203.0.113.10", "203.0.113.10"},
		"INV-17 before": {"sub_" + guid, guid},
		"INV-17 after":  {guid + "_audit", guid},
		"INV-17 digits": {"sub_" + subscriptionID, "00000000-1111-2222"},
		"INV-02 after":  {"090-0000-0000_memo", "090-0000-0000"},
		"INV-02 before": {"tel_090-0000-0000", "090-0000-0000"},
		"INV-15 and 19": {"web01.corp.example.com_access.log", "web01.corp.example.com"},
	} {
		t.Run(name, func(t *testing.T) { maskedAway(t, c.in, c.value) })
	}
}

func TestINV01ValuesWithBracketsAndQuotes(t *testing.T) {
	for name, c := range map[string]struct {
		in      string
		secrets []string
	}{
		"angle brackets":                {"password=<Dummy-Passw0rd>", []string{"Dummy-Passw0rd"}},
		"characters after replacement":  {"password=[REDACTED]tail99", []string{"tail99"}},
		"starts with square bracket":    {"password=[Du]mmy-Passw0rd", []string{"mmy-Passw0rd"}},
		"starts with curly brace":       {"password={Du}mmyPass", []string{"mmyPass"}},
		"characters after quotes":       {`password="Du"mmyPass`, []string{"mmyPass"}},
		"quote and space in the middle": {"api_key=Dum' myKey99", []string{"Dum'", "myKey99"}},
	} {
		t.Run(name, func(t *testing.T) { maskedAway(t, c.in, c.secrets...) })
	}
}

func TestINV02And04ValuesInAngleBrackets(t *testing.T) {
	maskedAway(t, "氏名,健康診断結果\n<山田太郎>,<要再検査>\n\n氏名: <佐藤花子>", "山田太郎", "要再検査", "佐藤花子")
}

// The columns and quotes of this CSV are valid, so it must succeed without leaving the values.
func TestINV01_02_04SecretsInQuotedCSVCell(t *testing.T) {
	for name, in := range map[string]string{
		"Cookie":            "メモ,氏名,健康診断結果\n\"Cookie: sid=dummy1\",山田太郎,要再検査",
		"connection string": "メモ,氏名,健康診断結果\n\"connection_string=Server=x;Password=Dummy-SqlPass-77\",山田太郎,要再検査",
	} {
		t.Run(name, func(t *testing.T) {
			maskedAway(t, in, "dummy1", "Dummy-SqlPass-77", "山田太郎", "要再検査")
		})
	}
}

func TestINV19SpreadsIntoFileNames(t *testing.T) {
	maskedAway(t, "host=web01\nweb01.log.1 と web01.conf を確認", "web01")
}

// ---- Possible leaks that mutation testing showed were not covered ----

func TestINV11KeyInInput(t *testing.T) {
	r := maskedAway(t, "設定値は "+testKey+" です", testKey)
	absent(t, "mapping", r.mapping, testKey)
}

func TestINV01URLSignatureAndAccountKey(t *testing.T) {
	for name, c := range map[string]struct{ in, secret string }{
		"SAS signature": {"https://stsample001.blob.core.windows.net/c/b?sv=2024-01-01&sig=DummySig%2Babc123%3D", "DummySig"},
		"AccountKey":    {"DefaultEndpointsProtocol=https;AccountName=stsample001;AccountKey=RHVtbXlBY2NvdW50S2V5OTk=;", "RHVtbXlBY2NvdW50S2V5"},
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

// Publicly available test card numbers.
func TestINV02CardLengths(t *testing.T) {
	for name, number := range map[string]string{
		"13 digits": "4222222222222",
		"14 digits": "30569309025904",
		"15 digits": "378282246310005",
		"16 digits": "5555555555554444",
	} {
		t.Run(name, func(t *testing.T) {
			expect(t, "番号 "+number+" を確認", "番号 <CARD_NUMBER> を確認", defaults())
		})
	}
}

func TestINV05IPv6Forms(t *testing.T) {
	for name, c := range map[string]struct{ in, address string }{
		"not abbreviated":              {"2001:0db8:0000:0000:0000:0000:0000:0001 から接続", "2001:0db8"},
		"abbreviated end":              {"2001:db8:: から接続", "2001:db8"},
		"leading ::, not loopback":     {"::2001:db8 から接続", "2001:db8"},
		"IPv4-mapped":                  {"::ffff:192.0.2.1 から接続", "192.0.2.1"},
		"brackets and port":            {"[2001:db8::1]:443 に接続", "2001:db8"},
		"right after key":              {"src=2001:db8::1", "2001:db8"},
		"full stop at end of sentence": {"接続元は2001:db8::1。", "2001:db8"},
	} {
		t.Run(name, func(t *testing.T) { maskedAway(t, c.in, c.address) })
	}
}

// A number whose check digit is 0 (the remainder for the first 11 digits is 1 or less).
func TestINV20CheckDigitZero(t *testing.T) {
	expect(t, "100000000030 を受領", "<MYNUMBER> を受領", defaults())
}

// Even though `.` is a boundary, attacker domain names are not changed.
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
	t.Run("CSV column", func(t *testing.T) {
		const in = "時間帯,システム障害\n午前,DBの停止"
		expect(t, in, in, defaults())
	})
	// Without one of the words above before it, "障害" is treated as a physical or mental disability.
	t.Run("disability", func(t *testing.T) {
		expect(t, "障害: 架空の視覚の障害", "障害: <SENSITIVE>", defaults())
	})
}

// 1767323045008 is a 13-digit epoch-millisecond value (a fictional time) that passes the card number check.
func TestINV14EpochMilliseconds(t *testing.T) {
	const millis = "1767323045008"
	t.Run("no clue", func(t *testing.T) {
		in := "ts=" + millis + " 開始\n" + millis + " 終了"
		expect(t, in, in, defaults())
	})
	t.Run("with card number key", func(t *testing.T) {
		expect(t, "カード番号: "+millis, "カード番号: <CARD_NUMBER>", defaults())
	})
}

// Lines before the quote closes are treated as inside the table, even if empty or without a comma.
func TestEDGE20LinesInsideUnclosedQuote(t *testing.T) {
	const header = "氏名,健康診断結果\n"
	for name, rows := range map[string]string{
		"line without comma":           "山田太郎,\"要再検査\nカンマなし\n佐藤花子,要精密検査\"",
		"empty line":                   "山田太郎,\"要再検査\n\n佐藤花子,要精密検査\"",
		"no comma on the opening line": "\"山田太郎\n佐藤花子,要精密検査",
	} {
		t.Run(name, func(t *testing.T) {
			mustFail(t, maskWith(t, header+rows, defaults()), "line 2")
			m, err := masking.NewMasker([]byte(testKey))
			if err != nil {
				t.Fatal(err)
			}
			absent(t, "MaskText result", m.MaskText(header+rows), "山田太郎", "要再検査", "佐藤花子", "要精密検査")
		})
	}
}

func TestEDGE21ExtraArguments(t *testing.T) {
	base := []string{"-in", inFile, "-out", outFile, "-map", mapFile}
	for name, extra := range map[string][]string{
		"space after comma":        {"-internal-domains", "corp.example.com,", "corp.example.org"},
		"extra argument at end":    {"-internal-domains", domains, "extra"},
		"extra argument in middle": {"extra", "-internal-domains", domains},
	} {
		t.Run(name, func(t *testing.T) {
			dir := workDir(t)
			write(t, filepath.Join(dir, inFile), "x")
			mustFail(t, execute(t, dir, testKey, append(append([]string{}, base...), extra...)...))
		})
	}
}

// ---- EDGE-23: links at or below the required directories ----

// edge23List is a valid list and also a valid input. If a path that must be rejected is accepted by
// mistake, the run therefore succeeds and the test notices it.
const (
	edge23Input = "web01 from 203.0.113.10"
	edge23Want  = "{host_A} from {ip_A}"
	edge23List  = "host,web01\n"
)

// linkKinds returns the kinds of directory link to test. Windows also has directory junctions.
func linkKinds() []string {
	if runtime.GOOS == "windows" {
		return []string{"symlink", "junction"}
	}
	return []string{"symlink"}
}

// makeLink creates a link in dir. Both link and target are slash-separated and relative to dir.
// A symbolic link is created with a relative target, and a junction with an absolute one.
func makeLink(t *testing.T, kind, dir, link, target string) {
	t.Helper()
	from, to := filepath.Join(dir, filepath.FromSlash(link)), filepath.Join(dir, filepath.FromSlash(target))
	if kind == "junction" {
		// cmd splits unquoted arguments at commas, and t.TempDir() can contain one. Go quotes only
		// arguments with a space or tab, and writes a literal quote as \", which cmd does not understand.
		// So pass the quoted paths in variables, which cmd expands before it splits the command.
		cmd := exec.Command("cmd", "/c", "mklink", "/J", "%EDGE23_LINK%", "%EDGE23_TARGET%")
		cmd.Env = append(os.Environ(), `EDGE23_LINK="`+from+`"`, `EDGE23_TARGET="`+to+`"`)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("cannot create a junction: %v\n%s", err, out)
		}
		return
	}
	rel, err := filepath.Rel(filepath.Dir(from), to)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, from); err != nil {
		if runtime.GOOS == "windows" && os.Getenv("CI") == "" {
			t.Skipf("cannot create a symbolic link without the privilege: %v", err)
		}
		t.Fatal(err)
	}
}

func makeDirs(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(name)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// snapshot lists every entry below dir, with the contents of regular files. It does not follow links.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %s", e.Type(), filepath.ToSlash(rel))
		if e.Type().IsRegular() {
			content, _ := read(t, path)
			fmt.Fprintf(&b, " %q", content)
		}
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// mustReject requires the run to fail, to show the option, and to create or change nothing in dir.
func mustReject(t *testing.T, dir, option string, args ...string) {
	t.Helper()
	before := snapshot(t, dir)
	r := execute(t, dir, testKey, args...)
	mustFail(t, r)
	// \b keeps "-in" from matching "-internal-domains" or "credential-input".
	if !regexp.MustCompile(regexp.QuoteMeta(option) + `\b`).MatchString(r.stdout + r.stderr) {
		t.Errorf("message does not mention the option %s: %q", option, r.stdout+r.stderr)
	}
	if after := snapshot(t, dir); after != before {
		t.Errorf("files were created or changed\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// edge23Args returns the arguments for a run with all four paths, replacing one of them.
func edge23Args(option, path string) []string {
	paths := map[string]string{"-in": inFile, "-known-values": knownFile, "-out": outFile, "-map": mapFile}
	if option != "" {
		paths[option] = path
	}
	args := []string{"-internal-domains", domains}
	for _, o := range []string{"-in", "-known-values", "-out", "-map"} {
		args = append(args, o, paths[o])
	}
	return args
}

// edge23Dir returns a working directory that holds a valid input and list.
func edge23Dir(t *testing.T) string {
	t.Helper()
	dir := workDir(t)
	write(t, filepath.Join(dir, inFile), edge23Input)
	write(t, filepath.Join(dir, knownFile), edge23List)
	return dir
}

// edge23Options maps each option to its required directory and to the other one.
var edge23Options = map[string]struct{ base, other string }{
	"-in":           {"credential-input", "credential-output"},
	"-known-values": {"credential-input", "credential-output"},
	"-out":          {"credential-output", "credential-input"},
	"-map":          {"credential-output", "credential-input"},
}

// (a) The actual location is outside the required directory.
func TestEDGE23LinkToOutside(t *testing.T) {
	// BASE and OTHER stand for the required directory and the other one.
	for name, c := range map[string]struct {
		links    [][2]string // link, target
		path     string
		fileLink bool // the link is to a file, so it cannot be a junction
	}{
		"file":                      {links: [][2]string{{"BASE/link", "outside/existing"}}, path: "BASE/link", fileLink: true},
		"file that does not exist":  {links: [][2]string{{"BASE/link", "outside/none"}}, path: "BASE/link", fileLink: true},
		"file link in subdirectory": {links: [][2]string{{"BASE/sub/link", "outside/existing"}}, path: "BASE/sub/link", fileLink: true},
		"chain of file links":       {links: [][2]string{{"BASE/second", "outside/existing"}, {"BASE/link", "BASE/second"}}, path: "BASE/link", fileLink: true},
		"chain of file links to a file that does not exist": {links: [][2]string{{"BASE/second", "outside/none"}, {"BASE/link", "BASE/second"}}, path: "BASE/link", fileLink: true},
		"directory":                               {links: [][2]string{{"BASE/link", "outside"}}, path: "BASE/link/existing"},
		"directory, file does not exist":          {links: [][2]string{{"BASE/link", "outside"}}, path: "BASE/link/none"},
		"directory link in subdirectory":          {links: [][2]string{{"BASE/sub/link", "outside"}}, path: "BASE/sub/link/existing"},
		"chain of directory links":                {links: [][2]string{{"BASE/second", "outside"}, {"BASE/link", "BASE/second"}}, path: "BASE/link/existing"},
		"parent directory":                        {links: [][2]string{{"BASE/link", "."}}, path: "BASE/link/outside/existing"},
		"directory with the same prefix":          {links: [][2]string{{"BASE/link", "BASE-other"}}, path: "BASE/link/existing"},
		"the other required directory":            {links: [][2]string{{"BASE/link", "OTHER"}}, path: "BASE/link/existing"},
		"parent reference after a directory link": {links: [][2]string{{"BASE/link", "outside/sub"}}, path: "BASE/link/../existing"},
	} {
		for _, kind := range linkKinds() {
			if c.fileLink && kind == "junction" {
				continue
			}
			for option, dirs := range edge23Options {
				t.Run(name+"/"+kind+"/"+strings.TrimPrefix(option, "-"), func(t *testing.T) {
					expand := strings.NewReplacer("BASE", dirs.base, "OTHER", dirs.other).Replace
					dir := edge23Dir(t)
					makeDirs(t, dir, "outside/sub", dirs.base+"/sub", dirs.base+"-other")
					// The file in dirs.base is the one found if ".." is applied before following the link.
					for _, d := range []string{"outside", dirs.base, dirs.base + "-other", dirs.other} {
						write(t, filepath.Join(dir, d, "existing"), edge23List)
					}
					for _, l := range c.links {
						makeLink(t, kind, dir, expand(l[0]), expand(l[1]))
					}
					mustReject(t, dir, option, edge23Args(option, expand(c.path))...)
				})
			}
		}
	}
}

// (b) credential-input/ or credential-output/ itself is a link. All paths in that directory are
// affected at once, so only the required option of each directory is passed.
func TestEDGE23RequiredDirectoryIsLink(t *testing.T) {
	for base, option := range map[string]string{"credential-input": "-in", "credential-output": "-out"} {
		for name, target := range map[string]string{
			"another directory":              "outside",
			"directory with the same name":   "outside/" + base,
			"inside the other required one":  edge23Options[option].other + "/sub",
			"the other required one, itself": edge23Options[option].other,
		} {
			for _, kind := range linkKinds() {
				t.Run(base+"/"+name+"/"+kind, func(t *testing.T) {
					dir := t.TempDir()
					makeDirs(t, dir, edge23Options[option].other, target)
					makeLink(t, kind, dir, base, target)
					write(t, filepath.Join(dir, inFile), edge23Input)
					mustReject(t, dir, option, "-in", inFile, "-out", outFile, "-internal-domains", domains)
				})
			}
		}
	}
}

// mustSucceedAt requires the run to succeed, with the output and the mapping readable at the given paths.
func mustSucceedAt(t *testing.T, dir, out, mapping string, args ...string) {
	t.Helper()
	r := execute(t, dir, testKey, args...)
	if r.code != 0 {
		t.Fatalf("did not succeed\nexit code: %d\nstderr: %s", r.code, r.stderr)
	}
	got, ok := read(t, filepath.Join(dir, filepath.FromSlash(out)))
	if !ok {
		t.Fatal("output file was not created")
	}
	tokens, err := match(edge23Want, got)
	if err != nil {
		t.Fatalf("%v\nwant: %q\ngot:  %s", err, edge23Want, clip(got))
	}
	m, ok := read(t, filepath.Join(dir, filepath.FromSlash(mapping)))
	if !ok {
		t.Fatal("mapping was not created")
	}
	for _, token := range tokens {
		if !strings.Contains(m, token) {
			t.Errorf("mapping does not contain %s: %s", token, clip(m))
		}
	}
}

// (c) The actual location is inside the required directory.
func TestEDGE23LinkToInside(t *testing.T) {
	for name, c := range map[string]struct {
		links    [][2]string
		path     string
		fileLink bool
		newFile  bool // the file does not exist yet, which only the outputs allow
	}{
		"file":                     {links: [][2]string{{"BASE/link", "BASE/sub/existing"}}, path: "BASE/link", fileLink: true},
		"file that does not exist": {links: [][2]string{{"BASE/link", "BASE/sub/none"}}, path: "BASE/link", fileLink: true, newFile: true},
		"directory":                {links: [][2]string{{"BASE/link", "BASE/sub"}}, path: "BASE/link/existing"},
		"directory, file does not exist": {links: [][2]string{{"BASE/link", "BASE/sub"}}, path: "BASE/link/none",
			newFile: true},
		"through outside and back": {links: [][2]string{{"outside/back", "BASE/sub"}, {"BASE/link", "outside/back"}},
			path: "BASE/link/existing"},
	} {
		for _, kind := range linkKinds() {
			if c.fileLink && kind == "junction" {
				continue
			}
			for option, dirs := range edge23Options {
				if c.newFile && dirs.base == "credential-input" {
					continue
				}
				t.Run(name+"/"+kind+"/"+strings.TrimPrefix(option, "-"), func(t *testing.T) {
					expand := strings.NewReplacer("BASE", dirs.base).Replace
					dir := edge23Dir(t)
					makeDirs(t, dir, "outside", dirs.base+"/sub")
					content := edge23List
					if option == "-in" {
						content = edge23Input
					}
					write(t, filepath.Join(dir, dirs.base, "sub", "existing"), content)
					for _, l := range c.links {
						makeLink(t, kind, dir, expand(l[0]), expand(l[1]))
					}
					out, mapping, path := outFile, mapFile, expand(c.path)
					switch option {
					case "-out":
						out = path
					case "-map":
						mapping = path
					}
					mustSucceedAt(t, dir, out, mapping, edge23Args(option, path)...)
				})
			}
		}
	}
}

// Links above credential-input/ and credential-output/ do not matter.
func TestEDGE23LinkAbove(t *testing.T) {
	for _, kind := range linkKinds() {
		setup := func(t *testing.T) (dir, link string) {
			parent := t.TempDir()
			makeDirs(t, parent, "real/credential-input", "real/credential-output")
			write(t, filepath.Join(parent, "real", inFile), edge23Input)
			write(t, filepath.Join(parent, "real", knownFile), edge23List)
			makeLink(t, kind, parent, "link", "real")
			return filepath.Join(parent, "real"), filepath.Join(parent, "link")
		}
		t.Run("working directory/"+kind, func(t *testing.T) {
			_, link := setup(t)
			t.Setenv("PWD", link) // as a shell does after cd into the link
			mustSucceedAt(t, link, outFile, mapFile, edge23Args("", "")...)
		})
		t.Run("absolute paths/"+kind, func(t *testing.T) {
			dir, link := setup(t)
			args := []string{"-internal-domains", domains}
			for option, path := range map[string]string{"-in": inFile, "-known-values": knownFile, "-out": outFile, "-map": mapFile} {
				args = append(args, option, filepath.Join(link, path))
			}
			mustSucceedAt(t, dir, outFile, mapFile, args...)
		})
	}
}

// ---- EDGE-22: internal domain names joined by "_" or ".." ----

func TestEDGE22JoinedInternalDomains(t *testing.T) {
	const (
		web = "web01.corp.example.com"
		db  = "db01.corp.example.com"
		app = "app01.corp.example.com"
		mq  = "mq01.corp.example.com"
		org = "web01.corp.example.org"
	)
	// The names stand for the placeholders {host_A}, {host_B}, ... in this order.
	for name, c := range map[string]struct {
		in, want string
		names    []string
	}{
		"underscore":             {web + "_" + db, "{host_A}_{host_B}", []string{web, db}},
		"two dots":               {web + ".." + db, "{host_A}..{host_B}", []string{web, db}},
		"underscore in a text":   {"from " + web + "_" + db + " failed", "from {host_A}_{host_B} failed", []string{web, db}},
		"two dots in a text":     {"from " + web + ".." + db + " failed", "from {host_A}..{host_B} failed", []string{web, db}},
		"underscore with a clue": {"host=" + web + "_" + db, "host={host_A}_{host_B}", []string{web, db}},
		"two dots with a clue":   {"host=" + web + ".." + db, "host={host_A}..{host_B}", []string{web, db}},

		"three with underscores": {web + "_" + db + "_" + app, "{host_A}_{host_B}_{host_C}", []string{web, db, app}},
		"three with two dots":    {web + ".." + db + ".." + app, "{host_A}..{host_B}..{host_C}", []string{web, db, app}},
		"four with underscores":  {web + "_" + db + "_" + app + "_" + mq, "{host_A}_{host_B}_{host_C}_{host_D}", []string{web, db, app, mq}},
		"four with two dots":     {web + ".." + db + ".." + app + ".." + mq, "{host_A}..{host_B}..{host_C}..{host_D}", []string{web, db, app, mq}},

		"underscore then two dots":  {web + "_" + db + ".." + app, "{host_A}_{host_B}..{host_C}", []string{web, db, app}},
		"two dots then underscore":  {web + ".." + db + "_" + app, "{host_A}..{host_B}_{host_C}", []string{web, db, app}},
		"both, joined separately":   {web + "_" + db + " " + app + ".." + mq, "{host_A}_{host_B} {host_C}..{host_D}", []string{web, db, app, mq}},
		"both, with the same names": {web + "_" + db + " " + web + ".." + db, "{host_A}_{host_B} {host_A}..{host_B}", []string{web, db}},

		"repeated with underscore":          {web + "_" + web, "{host_A}_{host_A}", []string{web}},
		"repeated with two dots":            {web + ".." + web, "{host_A}..{host_A}", []string{web}},
		"repeated with another between":     {web + "_" + db + "_" + web, "{host_A}_{host_B}_{host_A}", []string{web, db}},
		"repeated with both separators":     {web + "_" + web + ".." + web, "{host_A}_{host_A}..{host_A}", []string{web}},
		"repeated in the opposite order":    {web + "_" + db + " " + db + "_" + web, "{host_A}_{host_B} {host_B}_{host_A}", []string{web, db}},
		"repeated on its own, on same line": {web + ".." + db + " " + db, "{host_A}..{host_B} {host_B}", []string{web, db}},

		"underscore, alone on a later line":    {web + "_" + db + "\n" + db + "\n" + web, "{host_A}_{host_B}\n{host_B}\n{host_A}", []string{web, db}},
		"underscore, alone on an earlier line": {db + "\n" + web + "\n" + web + "_" + db, "{host_B}\n{host_A}\n{host_A}_{host_B}", []string{web, db}},
		"two dots, alone on a later line":      {web + ".." + db + "\n" + db + "\n" + web, "{host_A}..{host_B}\n{host_B}\n{host_A}", []string{web, db}},
		"two dots, alone on an earlier line":   {db + "\n" + web + "\n" + web + ".." + db, "{host_B}\n{host_A}\n{host_A}..{host_B}", []string{web, db}},
		"alone with a clue on another line":    {web + "_" + db + "\nhost=" + db, "{host_A}_{host_B}\nhost={host_B}", []string{web, db}},

		"the internal domain itself":     {"corp.example.com_" + web, "{host_A}_{host_B}", []string{"corp.example.com", web}},
		"different internal domains":     {web + "_" + org, "{host_A}_{host_B}", []string{web, org}},
		"different domains and two dots": {web + ".." + org, "{host_A}..{host_B}", []string{web, org}},
	} {
		t.Run(name, func(t *testing.T) {
			o := defaults()
			o.domains = "corp.example.com,corp.example.org"
			expectNames(t, c.in, c.want, o, c.names)
		})
	}
}

// ---- EDGE-24 and EDGE-25: "_" before and inside internal domain names ----

type joinedCase struct {
	in, want string
	known    string
	names    []string // what {host_A}, {host_B}, ... stand for, in this order
}

func runJoinedCases(t *testing.T, cases map[string]joinedCase) {
	t.Helper()
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			o := defaults()
			o.known = c.known
			expectNames(t, c.in, c.want, o, c.names)
		})
	}
}

func TestEDGE24PublicDomainBeforeInternalDomain(t *testing.T) {
	const (
		evil   = "evilcorp.example.com"
		web    = "web01.corp.example.com"
		db     = "db01.corp.example.com"
		joined = evil + "_" + web
		srv    = "_ldap._tcp.corp.example.com"
	)
	runJoinedCases(t, map[string]joinedCase{
		"joined only":               {in: joined, want: evil + "_{host_A}", names: []string{web}},
		"in a text":                 {in: "from " + joined + " failed", want: "from " + evil + "_{host_A} failed", names: []string{web}},
		"alone on a later line":     {in: joined + "\n" + web, want: evil + "_{host_A}\n{host_A}", names: []string{web}},
		"alone on an earlier line":  {in: web + "\n" + joined, want: "{host_A}\n" + evil + "_{host_A}", names: []string{web}},
		"with a clue":               {in: "host=" + joined, want: "host=" + evil + "_{host_A}", names: []string{web}},
		"with a clue, and alone":    {in: "host=" + joined + "\n" + web, want: "host=" + evil + "_{host_A}\n{host_A}", names: []string{web}},
		"with and without a clue":   {in: joined + "\nhost=" + joined, want: evil + "_{host_A}\nhost=" + evil + "_{host_A}", names: []string{web}},
		"another public domain":     {in: "cdn-1.attacker.example.net_" + web, want: "cdn-1.attacker.example.net_{host_A}", names: []string{web}},
		"two internal names follow": {in: joined + "_" + db, want: evil + "_{host_A}_{host_B}", names: []string{web, db}},

		"whole in the list":              {in: joined, want: "{host_A}", known: "host," + joined + "\n", names: []string{joined}},
		"whole in the list, with a clue": {in: "host=" + joined, want: "host={host_A}", known: "host," + joined + "\n", names: []string{joined}},
		"whole in the list, and alone":   {in: joined + "\n" + web, want: "{host_A}\n{host_B}", known: "host," + joined + "\n", names: []string{joined, web}},

		// The part before the "_" does not end with a domain name.
		"service record":             {in: srv, want: "{host_A}", names: []string{srv}},
		"service record in a text":   {in: "lookup " + srv + " failed", want: "lookup {host_A} failed", names: []string{srv}},
		"last label with one letter": {in: "node.a_" + web, want: "{host_A}", names: []string{"node.a_" + web}},
		"last label with a digit":    {in: "node.v2_" + web, want: "{host_A}", names: []string{"node.v2_" + web}},
	})
}

func TestEDGE25UnderscoreInHostPart(t *testing.T) {
	const (
		domain   = ".corp.example.com"
		web      = "web01" + domain
		db       = "db01" + domain
		logWeb   = "log_" + web
		errWeb   = "err_" + web
		oldLog   = "old_" + logWeb
		master   = "master" + domain
		dbMaster = "db_master" + domain
	)
	runJoinedCases(t, map[string]joinedCase{
		// (a) The whole is known to be one name, so it is not split even if the remainder appears alone.
		"a: clue with the domain":        {in: "host=" + dbMaster + "\n" + dbMaster + "\n" + master, want: "host={host_A}\n{host_A}\n{host_B}", names: []string{dbMaster, master}},
		"a: later clue with the domain":  {in: master + "\n" + dbMaster + "\nhost=" + dbMaster, want: "{host_A}\n{host_B}\nhost={host_B}", names: []string{master, dbMaster}},
		"a: clue without the domain":     {in: "host=db_master\n" + dbMaster + "\n" + master, want: "host={host_A}\n{host_B}\n{host_C}", names: []string{"db_master", dbMaster, master}},
		"a: later clue without domain":   {in: master + "\n" + dbMaster + "\nhost=db_master", want: "{host_A}\n{host_B}\nhost={host_C}", names: []string{master, dbMaster, "db_master"}},
		"a: in the list with the domain": {in: dbMaster + "\n" + master, want: "{host_A}\n{host_B}", known: "host," + dbMaster + "\n", names: []string{dbMaster, master}},
		"a: in the list without domain":  {in: dbMaster + "\n" + master, want: "{host_A}\n{host_B}", known: "host,db_master\n", names: []string{dbMaster, master}},
		"a: whole and remainder in list": {in: dbMaster, want: "{host_A}", known: "host," + dbMaster + "\nhost," + master + "\n", names: []string{dbMaster}},

		// (b) The remainder is known.
		"b: alone on an earlier line":     {in: web + "\n" + logWeb, want: "{host_A}\nlog_{host_A}", names: []string{web}},
		"b: alone on a later line":        {in: logWeb + "\n" + web, want: "log_{host_A}\n{host_A}", names: []string{web}},
		"b: alone on the same line":       {in: logWeb + " " + web, want: "log_{host_A} {host_A}", names: []string{web}},
		"b: alone with a clue":            {in: logWeb + "\nhost=" + web, want: "log_{host_A}\nhost={host_A}", names: []string{web}},
		"b: in the list":                  {in: logWeb, want: "log_{host_A}", known: "host," + web + "\n", names: []string{web}},
		"b: two prefixes":                 {in: logWeb + "\n" + errWeb + "\n" + web, want: "log_{host_A}\nerr_{host_A}\n{host_A}", names: []string{web}},
		"b: follows an internal name":     {in: "log_" + db + "\n" + web + "_" + db, want: "log_{host_A}\n{host_B}_{host_A}", names: []string{db, web}},
		"b: follows a public domain":      {in: logWeb + "\nevilcorp.example.com_" + web, want: "log_{host_A}\nevilcorp.example.com_{host_A}", names: []string{web}},
		"b: the rest is a known name":     {in: "app01_" + web + "\n" + web + "\nhost=app01", want: "{host_A}_{host_B}\n{host_B}\nhost={host_A}", names: []string{"app01", web}},
		"b: only the shortest is known":   {in: oldLog + "\n" + web, want: "old_log_{host_A}\n{host_A}", names: []string{web}},
		"b: longest, both in the list":    {in: oldLog, want: "old_{host_A}", known: "host," + web + "\nhost," + logWeb + "\n", names: []string{logWeb}},
		"b: longest, both in the input":   {in: oldLog + "\nhost=" + logWeb + "\n" + web, want: "old_{host_A}\nhost={host_A}\n{host_B}", names: []string{logWeb, web}},
		"b: longest, shorter comes first": {in: web + "\nhost=" + logWeb + "\n" + oldLog, want: "{host_A}\nhost={host_B}\nold_{host_B}", names: []string{web, logWeb}},

		// (c) Nothing shows how to split the name.
		"c: one name":                         {in: logWeb, want: "{host_A}", names: []string{logWeb}},
		"c: the same name twice":              {in: dbMaster + "\n" + dbMaster, want: "{host_A}\n{host_A}", names: []string{dbMaster}},
		"c: two prefixes":                     {in: logWeb + "\n" + errWeb, want: "{host_A}\n{host_B}", names: []string{logWeb, errWeb}},
		"c: two prefixes on one line":         {in: logWeb + " " + errWeb, want: "{host_A} {host_B}", names: []string{logWeb, errWeb}},
		"c: remainder known without a domain": {in: logWeb, want: "{host_A}", known: "host,web01\n", names: []string{logWeb}},
	})
}

// The part that stays in (b) is still subject to the other rules.
func TestEDGE25OtherRulesApplyToRest(t *testing.T) {
	const web = "web01.corp.example.com"
	expect(t, "203.0.113.10_"+web+"\n"+web, "{ip_A}_{host_A}\n{host_A}", defaults())
}
