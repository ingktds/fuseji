# Test specification: masking (fuseji)

Write this without looking at the implementation. Base expected values on requirements, laws, and rule documents.
Do not decide expected values by looking at the implementation's output.

## 0. Metadata

| Item | Content |
|---|---|
| Target | Package `fuseji` at the repository root (masking logic), `cmd/fuseji/` (CLI) |
| Spec author | ingktds |
| Created | 2026-12-19 |
| Source documents | The data masking guide (`docs/masking-guide.md`), the Act on the Protection of Personal Information (APPI, Article 2) and its Cabinet Order, the Personal Information Protection Commission guidelines (General Rules), the Unfair Competition Prevention Act (Article 2(6)), the METI "Management Guidelines for Trade Secrets" |
| Public interface covered | Functions and types: `NewMasker(key []byte) (*Masker, error)`, `(*Masker).MaskText(text string) string`, `(*Masker).Mask(text string) (string, error)`, `(*Masker).AddKnownValue(kind, value string) error`, `(*Masker).SetInternalDomains(domains []string)`, `(*Masker).Mapping() []MappingEntry`, `MappingEntry` (`Original`, `Token`)<br>CLI: `fuseji -in <input> -out <output> [-map <mapping>] -internal-domains <domain,domain> [-known-values <list>]`, environment variable `MASK_KEY` (the pseudonymization key)<br>`-internal-domains` specifies the internal domains, comma-separated<br>`-known-values` is optional and specifies a file with the list of known values. Each line is `kind,value`, where the kind is `name` (personal name), `host` (host name), or `azres` (Azure resource name) |

## 1. Purpose and scope

- Purpose: remove credentials, personal information, and information marked confidential from incident-analysis material (text), and pseudonymize IP addresses, internal host names (domain names), and Azure resource names and IDs so that they can still be correlated. It does not guarantee that the output is fit to publish (a residual check and human review are needed before publishing).
- In scope:
  - Masking text input (complete deletion of credentials; label replacement of direct identifiers, individual identification codes, and special care-required personal information; deletion of lines marked confidential; pseudonymization of IP addresses, internal host names (domain names), and Azure resources and IDs)
  - Creating the mapping between pseudonyms and original values
  - Detection using a list of known values specified by the user
  - Conversion by the CLI from an input file to an output file and mapping, and its behavior when something is specified incorrectly
- Out of scope:
  - Pseudonymizing or generalizing quasi-identifiers other than IP addresses (user IDs, session IDs, UAs, order numbers), and internal information other than internal host names, domain names, and Azure resources and IDs (file paths, etc.), because they are not part of this work. However, values in GUID form are pseudonymized even if they are user IDs or session IDs (INV-17).
  - Masking the domain names of public services and attackers, so that they stay readable for analysis.
  - Masking images, PDFs, and metadata, because only text is handled.
  - Judging whether a trade secret is useful or publicly known, because this cannot be decided mechanically from content and is done by a person.
  - Detecting special care-required personal information that is not a key-value pair (mentions in free text). It cannot be recognized automatically from values, so a person checks it.
  - Detecting personal names, addresses, host names, and Azure resource names that have no clue and are not in the list. They cannot be recognized from the text alone, so a person checks them.
  - Detecting Azure resource names that appear only inside the domain names of public services, with no other clue and no entry in the list. The form of a public service's domain name is not used as a clue.
  - The residual check and the decision to move files to `output/`, because the person using the tool does these.

## 2. Terms

Use the language of the domain. Do not rephrase in technical terms.

| Term | Definition |
|---|---|
| Credentials | Secret values used to authenticate or connect, such as passwords, API keys, tokens, private keys, DB connection strings, cookies, and `Authorization` headers |
| Personal information | Information about a living individual that can identify a specific individual. Includes information that can easily be collated with other information to identify an individual |
| Direct identifiers | Personal names, email addresses, phone numbers, addresses, card numbers, account numbers, dates of birth |
| Individual identification codes | Codes that are personal information on their own: My Number, passport numbers, driver's license numbers, basic pension numbers, insurer numbers, etc. |
| Special care-required personal information | Race, creed, social status, medical history, criminal record, the fact of having suffered damage from a crime, physical or mental disabilities, results of health checkups etc., guidance, medical treatment, or dispensing based on them or because of illness etc., and procedures in criminal cases and juvenile protection cases. Does not include information that merely allows an inference (such as the purchase history of religious books) |
| Quasi-identifiers | Values that help identify an individual when combined with other information, such as IP addresses, user IDs, and order numbers |
| Internal host names (domain names) | Names of servers and devices managed by one's own organization, and its domain names (example: `web01`). The internal domains are those the user specifies with `-internal-domains`, and their subdomains. Does not include the domain names of public services or attackers |
| Azure resource names | Names given to resources and resource groups on Azure, including those that appear in resource IDs |
| Azure IDs | Subscription IDs, tenant IDs, resource group IDs, resource IDs, client IDs (application IDs), object IDs (principal IDs). Values that identify an environment, organization, user, or resource |
| Confidential marking | A marking that shows something is managed as secret, such as 「社外秘」, 「極秘」, or "CONFIDENTIAL" |
| Complete deletion | Removing a value without leaving any part of it, not even the last few characters |
| Label replacement | Replacing a value with fixed notation that shows its type (example: `<EMAIL>`) |
| Pseudonymization | Replacing a value with other notation that gives no clue for recovering it without the key. The same value gets the same notation |
| Pseudonym | The notation after pseudonymization |
| Pseudonymization key | The secret value used to make pseudonyms |
| Mapping | The list pairing original values with pseudonyms. Treated as confidential |
| Clue | A way of writing that reveals the type of a value: a key name (`氏名:`, `host=`, etc.), an internal domain, the form of a resource ID, etc. Does not include honorifics (さん, 様) |
| Known-values list | A list, specified by the user, of personal names, host names, Azure resource names, etc. Treated as confidential and kept in `credential-input/` |
| CSV table | From a header row with 2 or more columns that includes the name of a column to mask, up to just before the next empty line or line without a comma. Commas inside quotes are not separators. A row whose quote does not close on the same line (including multi-line cells) is treated the same as a row whose column count differs from the header |

## 3. Invariants (what holds for any input)

Properties that hold regardless of the implementation. Write properties, not values.
"Guide" means the data masking guide. INV-01 to 05 and 15 to 17 apply only to values within the scope in section 1.
When detecting values, `_` counts as a boundary for every value (a value is detected even with `_` before or after it). The exception is `_` inside an internal domain name, which may be part of the host name; EDGE-24 and EDGE-25 decide how it is treated.

| ID | Invariant | Basis | Importance |
|---|---|---|---|
| INV-01 | No part of a credential value remains in the output. An unquoted value is taken to run to just before the next "key=" or to the end of the line (in a URL query, to just before a space or `&`) | Guide 1 (complete deletion), 6 | Required |
| INV-02 | Values of direct identifiers do not remain in the output and become fixed labels showing their type. Values recognizable by shape, such as email addresses, phone numbers, and card numbers, are covered even without a clue. Personal names and addresses are covered if they have a clue or are in the list. Dates of birth are covered if they have a clue, and become `<BIRTHDATE>` | Guide 1, 3; APPI Article 2(1); decision of the spec author | Required |
| INV-03 | Values of individual identification codes do not remain in the output and become labels | Guide 1; APPI Article 2(2) | Required |
| INV-04 | Values of special care-required personal information written as key-value pairs (`病歴: ○○`, `診断=○○`, a CSV column 「健康診断結果」, etc.) do not remain in the output and become labels. 「障害」 preceded by 「システム」, 「本番」, 「通信」, 「ネットワーク」, or 「サービス」 is a system failure, so it is not covered | Guide 1; APPI Article 2(3); decision of the spec author | Required |
| INV-05 | Original IP address values do not remain in the output and become pseudonyms | Guide 1, 2 | Required |
| INV-06 | The contents of lines with a confidential marking do not remain in the output | Guide 0, 1 | Required |
| INV-07 | The same value and the same key always give the same pseudonym (within one input and across runs) | Guide 1, 2 (consistency) | Required |
| INV-08 | Different keys give different pseudonyms for the same value (except by coincidence) | Guide 2 (do not use unkeyed hashes) | Required |
| INV-09 | Different values get different pseudonyms | Guide 2 (tracing the actions of attackers and affected users) | Required |
| INV-10 | If no key is specified, no masked result is produced | Guide 2; public interface declaration | Required |
| INV-11 | The pseudonymization key appears nowhere in the output, mapping, console output, or error messages | Guide "Ground rules" | Required |
| INV-12 | Every value pseudonymized in the output is in the mapping. The contents of the mapping are not included in the masked result. The mapping goes in `credential-output/`, not in `output/` | Guide "Ground rules"; decision of the spec author; public interface declaration | Required |
| INV-13 | The positions of line breaks in the input do not change in the output | Public interface declaration (`MaskText`) | Required |
| INV-14 | Timestamps do not change (except on lines with a confidential marking). A 13-digit number starting with `1` (epoch milliseconds) is taken to be a time, and does not become a card number without a clue such as a key name | Guide 1 (times are kept as is in principle) | Recommended |
| INV-15 | Internal host names (domain names) that have a clue or are in the list do not remain in the output and become pseudonyms. The domain names of public services and attackers do not change | Guide 1, 3; decision of the spec author | Required |
| INV-16 | Azure resource names that have a clue or are in the list do not remain in the output and become pseudonyms (including where they appear as part of a resource ID or a public service's domain name). The form of a public service's domain name is not a clue on its own | Guide 1, 3; decision of the spec author | Required |
| INV-17 | Values in subscription IDs, tenant IDs, resource group IDs, resource IDs, client IDs, and object IDs that identify an environment, organization, user, or resource do not remain in the output and become pseudonyms. Values in GUID form become `azid_` pseudonyms even without a clue | Guide 1 (internal names and IDs), Ground rules (mask when in doubt); decision of the spec author | Required |
| INV-18 | If no internal domains are specified, no masked result is produced, and the run exits with an error showing the cause and how to specify them | Decision of the spec author | Required |
| INV-19 | Host names and Azure resource names found through a clue get the same pseudonym where there is no clue in the same input (whether before or after). `_` and `-` count as boundaries (`web01` in `web01_error.log` is covered too). Unless an internal domain follows the `.`, `.` also counts as a boundary (`web01` in `web01.conf` is covered too). However, the domain names of public services and attackers do not change (INV-15). Generic words (`api`, `app`, `web`, `db`, `www`, `mail`, `nginx`, `apache`, `proxy`, `server`, `gateway`, `admin`, `host`, etc.) are pseudonymized only where there is a clue and are not spread elsewhere (values specified in the list are spread) | Guide 2 (consistency); decision of the spec author | Required |
| INV-20 | A 12-digit number without a clue such as a key name becomes `<MYNUMBER>` if the My Number check digit matches. If not, it is not treated as a My Number | Guide 1, Ground rules (mask when in doubt); decision of the spec author | Required |

### Notation after replacement

| Target | Notation |
|---|---|
| Credentials | `[REDACTED]` |
| Lines marked confidential | `[REDACTED CONFIDENTIAL]` |
| Email addresses, personal names, phone numbers, addresses | `<EMAIL>`, `<NAME>`, `<PHONE>`, `<ADDRESS>` |
| Card numbers, account numbers | `<CARD_NUMBER>`, `<ACCOUNT_NUMBER>` |
| Dates of birth | `<BIRTHDATE>` |
| My Number, other individual identification codes | `<MYNUMBER>`, `<ID_NUMBER>` |
| Special care-required personal information | `<SENSITIVE>` |
| Pseudonyms for IP addresses | `ip_` + 8 alphanumeric characters (example: `ip_3fa9c21b`) |
| Pseudonyms for internal host names (domain names) | `host_` + 8 alphanumeric characters |
| Pseudonyms for Azure resource names | `azres_` + 8 alphanumeric characters |
| Pseudonyms for Azure IDs | `azid_` + 8 alphanumeric characters |

## 4. Input and output examples

Representative normal cases. Write inputs and expected outputs as values whose basis a person can explain.
All data must be fictional. Do not use real data or parts of it.

- The internal domain is `corp.example.com`, and the key is a fictional value for testing.
- `ip_A`, `host_A`, `azres_A`, and `azid_A` stand for pseudonyms. Actual values only need to have the form in "Notation after replacement" (prefix + 8 alphanumeric characters). Within one example, the same symbol is the same pseudonym, and different symbols are different pseudonyms.
- `⏎` in inputs and outputs stands for a line break.
- Inputs and outputs stay in Japanese where the masker targets Japanese text.

| ID | Purpose | Input | Expected output | Basis |
|---|---|---|---|---|
| EX-01 | Deleting a password | `password=Dummy-Passw0rd!` | `password=[REDACTED]` | INV-01 |
| EX-02 | Deleting an API key | `api_key=dummy-key-0123456789` | `api_key=[REDACTED]` | INV-01 |
| EX-03 | Direct identifiers with key names | `氏名: 山田太郎 メール: taro@example.org 電話: 090-0000-0000` | `氏名: <NAME> メール: <EMAIL> 電話: <PHONE>` | INV-02 |
| EX-04 | A personal name in the list (the list contains `name,山田太郎`) | `山田太郎さんから問い合わせがあった` | `<NAME>さんから問い合わせがあった` | INV-02 |
| EX-05 | Address | `住所: 東京都架空区見本町1-2-3` | `住所: <ADDRESS>` | INV-02 |
| EX-06 | Card number (a test number) and account number | `カード番号: 4111 1111 1111 1111⏎口座番号: 0000000` | `カード番号: <CARD_NUMBER>⏎口座番号: <ACCOUNT_NUMBER>` | INV-02 |
| EX-07 | Individual identification codes | `マイナンバー: 123456789018⏎旅券番号: XX0000000` | `マイナンバー: <MYNUMBER>⏎旅券番号: <ID_NUMBER>` | INV-03 |
| EX-08 | Special care-required personal information | `病歴: 架空の病名A⏎診断=架空の病名B` | `病歴: <SENSITIVE>⏎診断=<SENSITIVE>` | INV-04 |
| EX-09 | CSV columns | `氏名,健康診断結果⏎山田太郎,要再検査` | `氏名,健康診断結果⏎<NAME>,<SENSITIVE>` | INV-02, 04 |
| EX-10 | Deleting only the line marked confidential | `開始⏎社外秘 次期計画のメモ⏎終了` | `開始⏎[REDACTED CONFIDENTIAL]⏎終了` | INV-06, 13 |
| EX-11 | Pseudonymizing IPs consistently, keeping times | `2026-01-02T03:04:05Z 203.0.113.10 から接続⏎2026-01-02T03:04:09Z 198.51.100.7 から接続⏎2026-01-02T03:05:00Z 203.0.113.10 が切断` | `2026-01-02T03:04:05Z ip_A から接続⏎2026-01-02T03:04:09Z ip_B から接続⏎2026-01-02T03:05:00Z ip_A が切断` | INV-05, 07, 09, 14 |
| EX-12 | Internal domain names and host names | `host=web01 dest=db01.corp.example.com` | `host=host_A dest=host_B` | INV-15 |
| EX-13 | Keeping the domain names of public services and attackers | `login.microsoftonline.com と attacker.example.net に接続` | Same as the input | INV-15 |
| EX-14 | An Azure resource ID, and a resource name inside a domain name | `/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/rg-sample/providers/Microsoft.Storage/storageAccounts/stsample001⏎https://stsample001.blob.core.windows.net/` | `/subscriptions/azid_A/resourceGroups/azres_A/providers/Microsoft.Storage/storageAccounts/azres_B⏎https://azres_B.blob.core.windows.net/` | INV-07, 16, 17 |
| EX-15 | Tenant ID, client ID, object ID | `tenantId: aaaaaaaa-0000-0000-0000-000000000001⏎clientId: bbbbbbbb-0000-0000-0000-000000000002⏎objectId: cccccccc-0000-0000-0000-000000000003` | `tenantId: azid_A⏎clientId: azid_B⏎objectId: azid_C` | INV-09, 17 |
| EX-16 | Information that merely allows an inference is not special care-required personal information | `宗教に関する本を1冊購入` | Same as the input | Section 2 (special care-required personal information) |
| EX-17 | Spreading a name found through a clue within the same input | `web01でエラーが発生した⏎host=web01` | `host_Aでエラーが発生した⏎host=host_A` | INV-19 |
| EX-18 | A host name and a resource name in the list (the list contains `host,web01` and `azres,stsample001`) | `web01から stsample001 の設定を変更した` | `host_Aから azres_A の設定を変更した` | INV-15, 16 |

If you cannot write an expected value, do not force it; write "undecided" and add it to section 7.

## 5. Boundary and error cases

"Exit with an error" means that the exit code is not 0 and neither the output file nor the mapping is created.

| ID | Situation | Expected behavior | Basis |
|---|---|---|---|
| EDGE-01 | Empty input | Succeeds with empty output. The mapping has no entries | INV-12, 13 |
| EDGE-02 | A single extremely long line (1 MB) | Satisfies the invariants, without truncating the line or outputting it unmasked | INV-01 to 06, 13 |
| EDGE-03 | The character encoding is not UTF-8 (Shift_JIS, etc.) | Exit with an error showing the cause | Decision of the spec author |
| EDGE-04 | The key (`MASK_KEY`) is not set or is empty | Exit with an error showing the cause and what to do next | INV-10 |
| EDGE-05 | Processing failed for only some lines | Fail as a whole and exit with an error showing the number of the failed line (in the form `line 2`) and the cause. The message does not include the contents of the line | Decision of the spec author; Guide "Ground rules" |
| EDGE-06 | `-internal-domains` is not set or is empty | Exit with an error showing the cause and how to specify it | INV-18 |
| EDGE-07 | `-in` or `-out` is not set | Exit with an error showing the usage | Public interface declaration |
| EDGE-08 | The input file does not exist | Exit with an error showing the cause | Public interface declaration |
| EDGE-09 | `-map` is not set | Succeeds and writes the output. No mapping is created | Public interface declaration |
| EDGE-10 | Domains that merely resemble the internal domain (`evilcorp.example.com`, `corp.example.com.attacker.example.net`) | Not treated as internal domains, and not changed | INV-15, section 2 |
| EDGE-11 | Multiple internal domains (`corp.example.com,corp.example.org`) | Both domains and their subdomains become pseudonyms | INV-15 |
| EDGE-12 | The same input is processed again with the same key | The output and mapping are the same as the first time | INV-07 |
| EDGE-13 | The same input is processed with a different key | The pseudonyms differ from the first time. Everything else is the same | INV-08 |
| EDGE-14 | No known-values list is specified | Succeeds, detecting only by clue and shape | Decision of the spec author |
| EDGE-15 | The specified list file does not exist | Exit with an error showing the cause | Decision of the spec author |
| EDGE-16 | `-in` or `-known-values` is outside `credential-input/`, or `-out` or `-map` is outside `credential-output/` (including paths that escape with `..`) | Exit with an error showing the option and the cause. The target file is neither created nor changed | Guide "Ground rules"; decision of the spec author |
| EDGE-17 | `-out` and `-map` specify the same file | Exit with an error showing the cause | Decision of the spec author |
| EDGE-18 | The known-values list is malformed (no separator, a kind other than `name`, `host`, or `azres`, or an empty value) | Exit with an error showing the cause. Neither the output nor the mapping is created | Decision of the spec author |
| EDGE-19 | Writing the output or mapping fails (the target directory does not exist, etc.) | Exit with an error showing the cause. Neither the output nor the mapping is left behind | Decision of the spec author |
| EDGE-20 | A CSV table has a row whose column count differs from the header (too many, too few, or an unclosed quote) | Fail as a whole, as in EDGE-05, because it is impossible to tell which column a value belongs to. `MaskText` redacts the whole row. A table ends at an empty line or a line without a comma, so a line without a comma does not count as "too few columns" (a row with an unclosed quote, and the lines until that quote closes, are treated as inside the table) | Decision of the spec author |
| EDGE-21 | There are extra arguments that are not parsed as options (such as a space after the comma, as in `-internal-domains a.example, b.example`) | Exit with an error showing the cause | Decision of the spec author |
| EDGE-22 | Two or more internal domain names on one line are joined by `_` or `..` (`web01.corp.example.com_db01.corp.example.com`, `web01.corp.example.com..db01.corp.example.com`) | Succeeds. Each name becomes its own pseudonym, and the `_` or `..` between them stays (`host_A_host_B`, `host_A..host_B`). If the same name appears more than once, it gets the same pseudonym each time | INV-07, 09, 15, section 3 (`_` counts as a boundary); decision of the spec author |
| EDGE-23 | A path given to `-in`, `-known-values`, `-out`, or `-map` passes through a symbolic link at or below `credential-input/` or `credential-output/` (the directory itself, a directory inside it, or the file) | Judged by the actual location after following every link, even if the file there does not exist yet.<br>(a) If the actual location is outside the directory required for that option in EDGE-16, exit with an error showing the option and the cause. The file there is neither created nor changed<br>(b) If `credential-input/` or `credential-output/` itself is a symbolic link, exit with an error in the same way, wherever it points<br>(c) If the actual location is inside the required directory, succeeds as without the link<br>Links above these directories (such as a working directory reached through a link) do not matter<br>Windows directory junctions are treated in the same way as symbolic links<br>`..` is applied after following the links before it, on Windows too. The location can therefore differ from the one Windows itself would open, because Windows removes `..` first | EDGE-16; Guide "Ground rules"; decision of the spec author |
| EDGE-24 | The domain name of a public service or attacker is joined by `_` before an internal domain name (`evilcorp.example.com_web01.corp.example.com`) | Succeeds. The part before the `_` and the `_` do not change, and the internal domain name becomes its own pseudonym (`evilcorp.example.com_host_A`), the same one as where `web01.corp.example.com` appears alone. This holds even with a clue such as `host=`, but not if the whole joined name is in the list (then the whole becomes one pseudonym).<br>The part before the `_` counts as a domain name if it ends with two or more labels joined by `.`, each made of letters, digits, and `-`, the last being two or more letters. `_ldap.` in `_ldap._tcp.corp.example.com` does not | INV-07, 15; decision of the spec author |
| EDGE-25 | The host part of an internal domain name contains `_`, and EDGE-22 and EDGE-24 do not apply (`log_web01.corp.example.com`, `db_master.corp.example.com`). The form alone does not show whether the part before the `_` belongs to the name | Succeeds. The first rule that applies decides. "Remainder" means what follows a `_`, up to the end of the internal domain name (`web01.corp.example.com`).<br>(a) If the whole name, with or without the internal domain, is in the list or is found in the same input through a clue other than the internal domain (such as `host=db_master.corp.example.com` or `host=db_master`), the whole becomes one pseudonym<br>(b) If the remainder, including the internal domain, is in the list or appears elsewhere in the same input (whether before or after) as a name of its own, not following a `_` that this rule has to judge, the remainder becomes the same pseudonym as there, and the part before it stays (`log_host_A`). The part that stays is still subject to the other rules. If several remainders qualify, the longest is used<br>(c) Otherwise, the whole becomes one pseudonym (`host_A`). `log_web01.corp.example.com` and `err_web01.corp.example.com` without `web01.corp.example.com` therefore get different pseudonyms | INV-07, 15, 19; Guide "Ground rules" (mask when in doubt); decision of the spec author |

## 6. Acceptance criteria

- [ ] All "required" invariants are tested and pass
- [ ] Every ID in sections 4 and 5 has a corresponding test
- [ ] Coverage is 90% or higher (a guide, not grounds for acceptance)
- [ ] The reason for each surviving mutant in mutation testing can be explained
- [ ] Tests do not pin down behavior that is not in the spec

## 7. Open questions

| ID | Content | Decided by | Due |
|---|---|---|---|
| Q-01 | How to specify internal domains (INV-15) → by an option or a configuration file | ingktds | Decided (2026-12-19) |
| Q-02 | Direct identifiers in text without a clue (INV-02) → include them in detection. Personal names are specified in the list | ingktds | Decided (2026-12-19) |
| Q-03 | Special care-required personal information and its "recognizable form" (INV-04) → key-value pairs | ingktds | Decided (2026-12-19) |
| Q-04 | Different values getting the same pseudonym (INV-09) → not allowed | ingktds | Decided (2026-12-19) |
| Q-05 | Where to put the mapping (INV-12) → in `credential-output/` | ingktds | Decided (2026-12-19) |
| Q-06 | Notation for fixed labels and pseudonyms → as in "Notation after replacement" in section 3 | ingktds | Decided (2026-12-19) |
| Q-07 | Client IDs and object IDs (INV-17) → mask them, because leaking them is dangerous | ingktds | Decided (2026-12-19) |
| Q-08 | Details of special care-required personal information in the Cabinet Order → checked against the text on e-Gov (APPI Article 2(3), Cabinet Order Article 2) and reflected in section 2 | ingktds | Checked (2026-12-19) |
| Q-09 | Behavior when no internal domains are specified → stop with an error (INV-18) | ingktds | Decided (2026-12-19) |
| Q-10 | Name and format for specifying internal domains (INV-15, 18) → comma-separated in the `-internal-domains` option. Add a configuration file only when it is needed | ingktds | Decided (2026-12-19) |
| Q-11 | Host names and Azure resource names without a clue (INV-15, 16, 19) → spread names found through a clue within the same input, and specify the rest in the list | ingktds | Decided (2026-12-19) |
| Q-12 | Unexpected character encoding (EDGE-03) → stop with an error | ingktds | Decided (2026-12-19) |
| Q-13 | Processing failure on some lines (EDGE-05) → fail as a whole | ingktds | Decided (2026-12-19) |
| Q-14 | How to specify the known-values list → specify one file with `-known-values`, with `kind,value` on each line | ingktds | Decided (2026-12-19) |
| Q-15 | GUIDs without a clue (INV-17) → make them `azid_` pseudonyms. GUIDs such as session IDs are covered too | ingktds | Decided (2026-12-19) |
| Q-16 | Azure resource names that appear only inside a public service's domain name (INV-16) → do not use as a clue; keep them | ingktds | Decided (2026-12-19) |
| Q-17 | Notation for dates of birth (INV-02) → `<BIRTHDATE>` | ingktds | Decided (2026-12-19) |
| Q-18 | Names that are generic words, such as `api` and `nginx` (INV-19) → pseudonymize only where there is a clue, and do not spread | ingktds | Decided (2026-12-19) |
| Q-19 | Joined names such as `web01_error.log` (INV-19) → treat `_` and `-` as boundaries | ingktds | Decided (2026-12-19) |
| Q-20 | Unquoted credentials containing spaces (INV-01) → delete to just before the next "key=" or to the end of the line | ingktds | Decided (2026-12-19) |
| Q-21 | Quoted cells spanning multiple lines (EDGE-20) → treat like rows with a different column count and stop with an error | ingktds | Decided (2026-12-19) |
| Q-22 | `.` after a name (INV-19) → treat as a boundary unless an internal domain follows. Do not change the domain names of public services and attackers | ingktds | Decided (2026-12-19) |
| Q-23 | `_` before or after a value → treat as a boundary for every value | ingktds | Decided (2026-12-19) |
| Q-27 | Rows in a CSV table whose column count differs from the header (EDGE-20) → stop with an error | ingktds | Decided (2026-12-19) |
| Q-28 | End of a CSV table (EDGE-20) → ends at an empty line or a line without a comma. A line without a comma does not count as "too few columns" | ingktds | Decided (2026-12-19) |
| Q-24 | Extra arguments (EDGE-21) → exit with an error | ingktds | Decided (2026-12-19) |
| Q-25 | Epoch milliseconds (INV-02, 14) → do not take 13 digits starting with `1` to be a card number without a clue | ingktds | Decided (2026-12-19) |
| Q-26 | System failures (INV-04) → do not cover 「障害」 preceded by 「システム」, 「本番」, 「通信」, 「ネットワーク」, or 「サービス」 | ingktds | Decided (2026-12-19) |
| Q-29 | Internal domain names joined by `_` or `..` (EDGE-22) → make each name its own pseudonym | ingktds | Decided (2026-12-20) |
| Q-30 | Symbolic links in the paths given to the CLI (EDGE-23) → judge by the actual location after following the links. Do not allow `credential-input/` or `credential-output/` itself to be a link | ingktds | Decided (2026-12-20) |
| Q-31 | Windows directory junctions in the paths given to the CLI (EDGE-23) → treat in the same way as symbolic links | ingktds | Decided (2026-12-20) |
| Q-32 | `..` after a link in the paths given to the CLI (EDGE-23) → apply it after following the link, on Windows too | ingktds | Decided (2026-12-20) |
| Q-33 | The domain name of a public service or attacker joined by `_` before an internal domain name (EDGE-24) → do not change it, and pseudonymize only the internal domain name | ingktds | Decided (2026-12-20) |
| Q-34 | `_` in the host part of an internal domain name (EDGE-25) → split only if the remainder also appears on its own or is in the list, and the whole is not known to be one name. Accept that `db_` stays if both `db_master` and `master` exist and nothing shows that `db_master` is one name | ingktds | Decided (2026-12-20) |

## 8. Constraints on the test author

- May read: this spec, declarations of the public interface (signatures, CLI flags), and the source documents.
- Must not read: implementation bodies (function bodies in `*.go`), or conversations and working notes from the implementation.
- Tie tests to the IDs in this spec. If you need an expected value that matches no ID, add an item to the spec first.
- If a test fails, report the failure without changing the implementation or the expected value.
  - Include in the report: the ID, input, expected value, and actual output.
- If you want to change an expected value, check with the spec author. Fix the spec first, then the test.
- Do not use values or excerpts from `credential-input/` or `credential-output/` in test fixtures.

## 9. Constraints on the implementer

- Base the work on: this spec, and the source documents and public interface declarations listed in section 0. Test code and the behavior of the existing implementation are not evidence of correctness.
- Must not read: test code (`*_test.go`).
- May run the tests. Use only the report items from section 8 (ID, input, expected value, actual output) from the results.
- Do not implement to fit the tests. Do not add special cases just to make a test pass. Do not conform to expected values that have no basis in the spec.
- Do not change test code or expected values.
- If you need to decide new behavior that is not in the spec, or the spec contradicts itself or the source documents, do not proceed on an interpretation; check with the spec author. Fix the spec before implementing.
- The implementer may decide how to build things that are not visible from outside (regular expressions, code structure, etc.).

### Where to send a failing test

This depends on the cause of the failure.

| Cause of failure | Where it goes |
|---|---|
| The implementation violates the spec | The implementer fixes it (the spec does not change) |
| It is missing from the spec, ambiguous, or contradictory | The spec author fixes the spec, then the tests and implementation are fixed |
| The test demands something different from the spec | The test author fixes it |

Write general rules in the spec, not individual failures (example: "`_` counts as a boundary").

## 10. Review log

| Date | Reviewer | What was reviewed | Result |
|---|---|---|---|
| 2026-12-19 | ingktds | Checked the basis of the expected values | OK |
