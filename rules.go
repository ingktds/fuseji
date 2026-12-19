package fuseji

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

// 個人情報保護法の定義に基づくルール。
//   - 個人情報（法第2条第1項）: 氏名、住所、生年月日、連絡先など、特定の個人を識別できる情報。
//   - 個人識別符号（法第2条第2項・施行令第1条）: マイナンバー、旅券番号、運転免許証番号、
//     基礎年金番号、保険者番号など。身体の特徴のデータ（指紋・顔・DNAなど）は文字列から判定できない。
//   - 要配慮個人情報（法第2条第3項・施行令第2条）: 人種、信条、社会的身分、病歴、犯罪の経歴、
//     犯罪により害を被った事実、障害、健康診断等の結果など。
//
// 不正競争防止法の「営業秘密」は内容から機械的に判定できないため、秘密管理性を示す表示がある行を丸ごと伏せる。

var (
	confidentialMarkerPattern = regexp.MustCompile(`(?i)社外秘|極秘|部外秘|秘密情報|取扱注意|\bconfidential\b|internal use only|company secret`)

	emailPattern    = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	postalPattern   = regexp.MustCompile(`〒\s?\d{3}-?\d{4}`)
	cardPattern     = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)
	myNumberPattern = regexp.MustCompile(`\b\d{4}[ -]?\d{4}[ -]?\d{4}\b`)
	passportPattern = regexp.MustCompile(`\b[A-Z]{2}\d{7}\b`)
	phonePattern    = regexp.MustCompile(`(?:\+81[- ]?\d{1,4}[- ]\d{1,4}[- ]\d{3,4}|\(0\d{1,4}\) ?\d{1,4}-\d{4}|\b0\d{1,4}-\d{1,4}-\d{4}|\b0[5789]0\d{8}|\b0[5789]0 \d{4} \d{4}|\b0\d \d{4} \d{4}|\b0\d{2} \d{3} \d{4})\b`)
	addressPattern  = regexp.MustCompile(`(?:北海道|東京都|京都府|大阪府|(?:` + prefectureNames + `)県)[^\s,，、"'<>]{2,}`)
	datePrefix      = regexp.MustCompile(`^(?:19|20)\d\d-[01]\d-[0-3]\d`)
	nonDigit        = regexp.MustCompile(`\D`)

	// nextField は、同じ行で次の「項目名: 値」が始まる位置を表す。
	nextField = regexp.MustCompile(`[ 　]+[^\s:=：,]{1,30}[:=：]`)
)

// prefectureNames は「県」を除いた県名。都・道・府は addressPattern に直接書いている。
const prefectureNames = "青森|岩手|宮城|秋田|山形|福島|茨城|栃木|群馬|埼玉|千葉|神奈川|新潟|富山|石川|福井|山梨|長野|岐阜|静岡|愛知|三重|滋賀|兵庫|奈良|和歌山|鳥取|島根|岡山|広島|山口|徳島|香川|愛媛|高知|福岡|佐賀|長崎|熊本|大分|宮崎|鹿児島|沖縄"

// fieldRule は、項目名（「キー: 値」のキー、またはCSVの列名）ごとの置き換え先。
type fieldRule struct {
	asciiKeys    []string
	japaneseKeys []string
	label        string
}

var fieldRules = []fieldRule{
	{[]string{"name", "full_name", "first_name", "last_name", "customer_name", "user_name", "kana"},
		[]string{"氏名", "名前", "姓名", "フリガナ", "ふりがな"}, "<NAME>"},
	{[]string{"address", "addr", "street", "zip", "zipcode", "postal_code"},
		[]string{"住所", "所在地", "届け先", "届先", "郵便番号"}, "<ADDRESS>"},
	{[]string{"birthday", "birth_date", "birthdate", "date_of_birth", "dob"},
		[]string{"生年月日", "誕生日"}, "<BIRTHDATE>"},
	{[]string{"tel", "phone", "phone_number", "mobile"},
		[]string{"電話番号", "電話", "携帯"}, "<PHONE>"},
	{[]string{"card_number", "card_no", "credit_card"},
		[]string{"クレジットカード番号", "カード番号"}, "<CARD_NUMBER>"},
	{[]string{"account_number", "account_no", "bank_account"},
		[]string{"口座番号"}, "<ACCOUNT_NUMBER>"},
	{[]string{"my_number", "mynumber", "individual_number"},
		[]string{"マイナンバー", "個人番号"}, "<MYNUMBER>"},
	{[]string{"license_number", "license_no", "passport_number", "passport_no", "pension_number", "insurer_number"},
		[]string{"運転免許証番号", "免許証番号", "運転免許番号", "基礎年金番号", "年金番号", "被保険者番号", "保険者番号", "保険証番号", "旅券番号", "パスポート番号", "住民票コード"}, "<ID_NUMBER>"},
	{[]string{"diagnosis", "disease", "medical_history", "religion", "race", "ethnicity", "criminal_record", "disability"},
		[]string{"病歴", "既往歴", "病名", "診断結果", "診断", "傷病", "障害", "健康診断結果", "健康診断", "診療", "処方", "人種", "民族", "信条", "宗教", "社会的身分", "犯罪歴", "前科", "逮捕歴", "被害歴"}, "<SENSITIVE>"},
}

// contextRule は「キー: 値」「キー=値」「"キー": "値"」の値をラベルに置換する。
type contextRule struct {
	prefix *regexp.Regexp
	label  string
}

var contextRules = newContextRules(fieldRules)

func newContextRules(rules []fieldRule) []contextRule {
	compiled := make([]contextRule, len(rules))
	for i, rule := range rules {
		keys := `\b(?:` + strings.Join(rule.asciiKeys, "|") + `)|` + strings.Join(rule.japaneseKeys, "|")
		compiled[i] = contextRule{regexp.MustCompile(`(?i)(?:` + keys + `)` + keySuffix), rule.label}
	}
	return compiled
}

func (r contextRule) apply(line string) string {
	return replaceValues(line, r.prefix, func(key, start int) (int, string) {
		if strings.HasPrefix(line[key:], "障害") && isSystemFailure(line[:key]) {
			return 0, ""
		}
		rest := line[start:]
		if quote := openingQuote(rest); quote != "" {
			return quotedValue(rest, quote, r.label)
		}
		if (rest[0] == '[' || rest[0] == '{') && !strings.HasPrefix(rest, redacted) {
			return bracketLength(rest), r.label
		}
		length := unquotedFieldLength(rest)
		value := rest[:length]
		// address などの項目のIPアドレスは、仮名にするので残す。
		if isReplaced(value) || r.label == "<ADDRESS>" && isIPAddress(value) {
			return 0, ""
		}
		return length, r.label
	})
}

func unquotedFieldLength(rest string) int {
	// 次の項目の手前までに限ってから区切りを探す（長い行で、行末まで何度も走査しない）。
	end := len(rest)
	if next := nextField.FindStringIndex(rest); next != nil {
		end = next[0]
	}
	for i, c := range rest[:end] {
		// 単語の中のアポストロフィ（O'Brien）は区切りにしない。
		if strings.ContainsRune(",，&;|\t\"'}\\", c) && (c != '\'' || !isApostrophe(rest, i)) {
			end = i
			break
		}
	}
	return len(strings.TrimRight(rest[:end], " 　"))
}

func isIPAddress(value string) bool {
	if _, err := netip.ParseAddr(value); err == nil {
		return true
	}
	_, err := netip.ParseAddrPort(value)
	return err == nil
}

// replaceShape は pattern に一致する部分を置き換える。"_" も単語の区切りとして扱う。
func replaceShape(line string, pattern *regexp.Regexp, replace func(string) string) string {
	spans := pattern.FindAllStringIndex(strings.ReplaceAll(shadow(line, "~"), "_", "~"), -1)
	return replaceSpans(line, spans, func(start, end int) (string, bool) {
		return replace(line[start:end]), true
	})
}

// maskShapes は、手がかりがなくても形で分かる値を置き換える。
func maskShapes(line string) string {
	fixed := func(label string) func(string) string {
		return func(string) string { return label }
	}
	line = postalPattern.ReplaceAllString(line, "<ADDRESS>")
	line = replaceShape(line, cardPattern, maskCard)
	line = replaceShape(line, myNumberPattern, func(candidate string) string {
		if !myNumberValid(nonDigit.ReplaceAllString(candidate, "")) {
			return candidate
		}
		return "<MYNUMBER>"
	})
	line = replaceShape(line, passportPattern, fixed("<ID_NUMBER>"))
	line = replaceShape(line, phonePattern, fixed("<PHONE>"))
	return addressPattern.ReplaceAllString(line, "<ADDRESS>")
}

// isSystemFailure は、「障害」の前の語から、システムの障害を表すかを判定する。
func isSystemFailure(before string) bool {
	for _, word := range []string{"システム", "本番", "通信", "ネットワーク", "サービス"} {
		if strings.HasSuffix(before, word) {
			return true
		}
	}
	return false
}

// maskCard は、後ろや前に別の数字が続く場合に備え、区切りで分けた範囲も検査する。
func maskCard(candidate string) string {
	if looksLikeTime(candidate) {
		return candidate
	}
	starts, ends := []int{0}, []int{len(candidate)}
	for i := 0; i < len(candidate); i++ {
		if candidate[i] == ' ' || candidate[i] == '-' {
			starts, ends = append(starts, i+1), append(ends, i)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(ends)))
	for _, start := range starts {
		for _, end := range ends {
			if end <= start {
				continue
			}
			digits := nonDigit.ReplaceAllString(candidate[start:end], "")
			// 1 で始まる13桁は、エポックミリ秒の時刻とみなす。
			if end-start == 13 && len(digits) == 13 && digits[0] == '1' {
				continue
			}
			if len(digits) >= 13 && len(digits) <= 19 && luhnValid(digits) {
				return candidate[:start] + "<CARD_NUMBER>" + candidate[end:]
			}
		}
	}
	return candidate
}

// looksLikeTime は、数字の並びがタイムスタンプかを判定する。
func looksLikeTime(candidate string) bool {
	if datePrefix.MatchString(candidate) {
		return true
	}
	for _, layout := range []string{"20060102150405", "200601021504"} {
		if t, err := time.Parse(layout, candidate); err == nil && t.Year() >= 1990 && t.Year() < 2100 {
			return true
		}
	}
	return false
}

func luhnValid(digits string) bool {
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		digit := int(digits[i] - '0')
		if double {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}
		sum += digit
		double = !double
	}
	return len(digits) > 0 && sum%10 == 0
}

// myNumberValid は、個人番号（12桁）のチェックデジットを検証する。
func myNumberValid(digits string) bool {
	if len(digits) != 12 {
		return false
	}
	sum := 0
	for position := 1; position <= 11; position++ {
		digit := int(digits[11-position] - '0')
		weight := position + 1
		if position > 6 {
			weight = position - 5
		}
		sum += digit * weight
	}
	checkDigit := 0
	if remainder := sum % 11; remainder > 1 {
		checkDigit = 11 - remainder
	}
	return int(digits[11]-'0') == checkDigit
}
