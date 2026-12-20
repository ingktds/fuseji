# Data masking

How to remove customer and confidential information from incident-analysis material.
Follow this procedure when handling confidential data with this tool.

## Ground rules

- Keep original data in `credential-input/`, and intermediate files to be masked and the mapping in `credential-output/`.
- **Until a result has been verified as masked, treat it as `credential-output/` material.** Only verified results may go to `output/`.
- The mapping (original value ↔ token) and the pseudonymization key are confidential. Do not write them in tracked files.
- When in doubt about a value, mask it.

## 0. Definitions

"Confidential information" is not a legal term. Decide by applying the definitions below, which are based on Japanese law.

**Personal information** (Act on the Protection of Personal Information (APPI), Article 2(1)): information about a living individual that can identify a specific individual by name, date of birth, etc. It includes information that can easily be collated with other information to identify an individual.

**Individual identification codes** (APPI Article 2(2); Cabinet Order Article 1): codes that are personal information on their own.
- Codes converted from physical features (DNA, face, iris, voiceprint, gait, veins, fingerprints and palm prints)
- Individual Numbers (My Number), passport numbers, basic pension numbers, driver's license numbers, resident record codes, the various insurer and insured-person numbers, etc.

**Special care-required personal information** (APPI Article 2(3); Cabinet Order Article 2): information that needs special care because it could lead to unfair discrimination or prejudice.
- Race, creed, social status, medical history, criminal record, the fact of having suffered damage from a crime
- Items set by Cabinet Order: physical, intellectual, and mental disabilities; results of health checkups etc.; guidance, medical treatment, and dispensing based on them; procedures in criminal cases and juvenile protection cases

**Confidential information (trade secrets)** (Unfair Competition Prevention Act, Article 2(6)): information that meets all three of these requirements.
- Managed as secret: it is managed as a secret (markings such as 「社外秘」, access restrictions)
- Useful: technical or business information useful for business activities
- Not publicly known

Trade secrets cannot be recognized mechanically from their content. This tool redacts lines with a marking that shows secret management (社外秘, 極秘, CONFIDENTIAL, etc.),
and deletes the values of authentication and secret information (keys, tokens, connection strings). A person must judge usefulness and whether the information is publicly known.

Sources (in Japanese):
- Personal Information Protection Commission, "Guidelines on the Act on the Protection of Personal Information (General Rules)" https://www.ppc.go.jp/personalinfo/legal/guidelines_tsusoku/
- Cabinet Order to Enforce the Act on the Protection of Personal Information (Japanese Law Translation Database System) https://www.japaneselawtranslation.go.jp/ja/laws/view/2885/ja
- Ministry of Economy, Trade and Industry, "Management Guidelines for Trade Secrets" https://www.meti.go.jp/policy/economy/chizai/chiteki/guideline/h31ts.pdf

Laws and guidelines get amended. Refer to items by name rather than by article number, and check the latest original text in practice.
The items of special care-required personal information were checked against the text on e-Gov (APPI Article 2(3), Cabinet Order Article 2) on 2026-12-19. Information that merely allows an inference (such as buying a book about religion) is not included.

## 1. Classification

| Type | Examples | Method |
|---|---|---|
| Credentials | Passwords, API keys, tokens, private keys, DB connection strings, cookies, `Authorization` headers | **Complete deletion** (no partial display either) |
| Direct identifiers | Personal names, email addresses, phone numbers, addresses, card numbers, account numbers | Replace with a fixed label (`<EMAIL>`) |
| Quasi-identifiers | IPs, user IDs, session IDs, UAs, order numbers | **Pseudonymize** (same value, same token) |
| Internal names and IDs | Internal host and domain names, Azure resource names, subscription IDs, tenant IDs, resource group IDs, resource IDs, client IDs, object IDs | **Pseudonymize** (keep the domain names of public services and attackers) |
| Other internal information | File paths, etc. | Pseudonymize or generalize |
| Individual identification codes | My Number, passport numbers, driver's license numbers, basic pension numbers, insurer numbers | Replace with a label (`<MYNUMBER>`, `<ID_NUMBER>`, etc.) |
| Special care-required personal information | Medical history, diagnoses, disabilities, health checkup results, creed and religion, criminal record | Replace with a label (`<SENSITIVE>`). Only key-value pairs are detected automatically; a person checks free text |
| Information marked confidential | Lines marked 社外秘, 極秘, or CONFIDENTIAL | Delete the whole line (`[REDACTED CONFIDENTIAL]`) |
| Times | Timestamps | Keep as is, in principle. Round them if not needed for correlation |

## 2. Methods

- **Full masking**: replace with `[REDACTED]` or `<TYPE>`. For when re-identification is not needed.
- **Pseudonymization**: make a token of the form `kind_8 alphanumeric characters` (example: `ip_3fa9c21b`) from an HMAC with a secret key. Different values must never get the same token. **Keep it consistent**, so that the actions of attackers and affected users can be traced. Do not use unkeyed hashes; a dictionary attack can reverse them.
- **Partial masking**: keep only the part needed for analysis (example: IPs to /24, email addresses to the domain only).
- **Generalization**: reduce dates and times to days, amounts to ranges, and so on.

Notation after replacement:

| Target | Notation |
|---|---|
| Credentials | `[REDACTED]` |
| Lines marked confidential | `[REDACTED CONFIDENTIAL]` |
| Email addresses, personal names, phone numbers, addresses | `<EMAIL>`, `<NAME>`, `<PHONE>`, `<ADDRESS>` |
| Card numbers, account numbers | `<CARD_NUMBER>`, `<ACCOUNT_NUMBER>` |
| My Number, other individual identification codes | `<MYNUMBER>`, `<ID_NUMBER>` |
| Special care-required personal information | `<SENSITIVE>` |
| Pseudonyms | `ip_`, `host_` (internal host and domain names), `azres_` (Azure resource names), `azid_` (Azure IDs) + 8 alphanumeric characters |

## 3. Procedure

1. List the target files and check their types (logs, CSV, images, PDF, documents).
2. Identify the items they contain, using the classification table above.
3. Decide the replacement rules (regular expressions + a list of known values). Do not rely on regular expressions alone.
   - Specify the internal domains (`-internal-domains`, comma-separated). It is an error to leave them out.
   - Specify personal names, host names, and Azure resource names that have no clue in the known-values list (`-known-values`; one `kind,value` per line, where the kind is `name`, `host`, or `azres`). The list is confidential, so keep it in `credential-input/`.
   - Host and resource names found through a clue are also replaced where there is no clue in the same input.
   - If the input is not UTF-8, or some line cannot be processed (including CSV rows whose column count differs from the header), the whole run fails and no output is written. If other content follows a CSV table, separate it with an empty line.
4. Write the masked result to `credential-output/`.
5. Run the **residual check** (below).
6. Move only what passes to `output/`.

## 4. Notes on SQLi-related logs

- As a result of attack payloads, customer information easily gets into URL parameters, POST bodies, cookies, `Referer`, and error messages.
- Check response bodies too, in case responses contain extracted customer data.
- Decide whether attacker IPs may be published before masking them (masked by default).

## 5. Residual check

- Search the entire masked file with `grep -rF` for representative values from the original data (personal names, email addresses, IPs, IDs, internal host and domain names, Azure resource names and IDs), and confirm there are 0 hits.
- Search with generic patterns too: email addresses, phone numbers, card numbers (Luhn), `password=`, `token=`, `Bearer `, private key headers.
- For images and PDFs, also check the text layer, metadata (author, paths, device names), and hidden layers. Burn in masks as solid fills; do not use blur.
- Before adding to Git, review the full text with `git diff --cached`.

## 6. Do not

- Copy values, excerpts, or summaries from `credential-*` into tracked files, commit messages, or external services such as Slack, Notion, or Artifacts.
- Use real data in test fixtures (use fictional data).
- Keep the last few characters of a credential in order to "show just a part".
- Put the mapping outside `credential-output/` (inside `credential-output/`, it may be in the same directory as the masked result). Only the masked result moves to `output/`.
