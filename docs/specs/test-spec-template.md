# Test specification: <target name>

Write this without looking at the implementation. Base expected values on requirements, laws, and rule documents.
Do not decide expected values by looking at the implementation's output.

## 0. Metadata

| Item | Content |
|---|---|
| Target | `internal/<package>/` (example: `internal/masking/`) |
| Spec author | |
| Created | |
| Source documents | (example: the data masking guide, the guidelines on the Act on the Protection of Personal Information) |
| Public interface covered | (function names, CLI flags, etc. Do not write names internal to the implementation) |

## 1. Purpose and scope

- Purpose: (what this feature guarantees, in 1 or 2 sentences)
- In scope: (inputs and behavior the spec covers)
- Out of scope: (what this spec does not check, and why)

## 2. Terms

Use the language of the domain. Do not rephrase in technical terms.

| Term | Definition |
|---|---|
| | |

## 3. Invariants (what holds for any input)

Properties that hold regardless of the implementation. Write properties, not values.

| ID | Invariant | Basis | Importance |
|---|---|---|---|
| INV-01 | (example: not a single character of a credential remains in the output) | | Required |
| INV-02 | (example: the same input and the same key always give the same result) | | Required |
| INV-03 | (example: different keys give different pseudonymization results) | | Required |

## 4. Input and output examples

Representative normal cases. Write inputs and expected outputs as values whose basis a person can explain.
All data must be fictional. Do not use real data or parts of it.

| ID | Purpose | Input | Expected output | Basis |
|---|---|---|---|---|
| EX-01 | | | | |

If you cannot write an expected value, do not force it; write "undecided" and add it to section 7.

## 5. Boundary and error cases

| ID | Situation | Expected behavior | Basis |
|---|---|---|---|
| EDGE-01 | Empty input | | |
| EDGE-02 | A single extremely long line | | |
| EDGE-03 | Unexpected character encoding | | |
| EDGE-04 | A required setting (such as the key) is not set | (exit with an error, showing the cause and what to do next) | |
| EDGE-05 | Processing failed for only some lines | | |

## 6. Acceptance criteria

- [ ] All "required" invariants are tested and pass
- [ ] Every ID in sections 4 and 5 has a corresponding test
- [ ] Coverage is 90% or higher (a guide, not grounds for acceptance)
- [ ] The reason for each surviving mutant in mutation testing can be explained
- [ ] Tests do not pin down behavior that is not in the spec

## 7. Open questions

| ID | Content | Decided by | Due |
|---|---|---|---|
| Q-01 | | | |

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
| | | Checked the basis of the expected values | |
