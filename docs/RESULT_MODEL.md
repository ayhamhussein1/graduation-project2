# Evidence model and exact grouping

Stage8 status: PASSED. Acceptance results and limitations are recorded below.

The four adapters return the same `ParsedResult`/`Finding` contract. Execution
state, security conclusion and evidence quality are separate. Observations
include port/service inventory and limited non-detection. A finding needs its
own reasoned basis; no open port, failed execution or missing result proves a
vulnerability or a clean target.

The consolidated assessment view is read-only. It does not rewrite original
scan results, reclassify an observation, manufacture a CVE/CVSS or promote
tool-reported evidence into verified exploitability.

Grouping uses exact agreement of record kind, tool, target, location, category,
title and classification (including severity basis, confidence, verification,
recommendation and references). Different ports/paths/accounts or contradictory
classification remain separate. There is no fuzzy text matching. Tool versions,
observed times, evidence text, original source identifiers and scan identities
remain available for every grouped source. Repeated identical source copies
may be represented once; differing evidence from one source remains distinct.

The source trace includes the saved scan link, execution state, conclusion,
partial flag, tool/parser versions and a bounded provenance subset. File paths,
credentials and arbitrary extra metadata are not part of that subset. Missing
or malformed structured records are explicitly unavailable, never zero findings
as a security verdict. Existing relational records without a reliable record
kind are not guessed into findings.

The UI loads50scans per page, with the actual scan count and page navigation.
Grouping, text search and tool/severity/record-kind filters apply to the current
page. Counts are labelled for that page/selection, not a global deduplicated
vulnerability count. Search is plain text and limited to160characters. Source
text is escaped in HTML and references are displayed as text.

Acceptance requires independent tests of distinct locations/classifications,
source retention, missing/partial evidence, filtering and HTML isolation, plus
replay of the archived actual outputs from all four tools. Replay is explicitly
labelled as interpretation of existing evidence; it is not a newly executed scan.

## Actual acceptance checks

- Independent aggregation/filter tests:51passed; UI tests:30passed, including
  authentication, assessment isolation, escaped source text, partial/failed
  evidence, invalid filters and51scans split into50+1without hidden truncation.
- Windows common/output/existing web regression:147passed,2POSIX skips.
- Archived-source replay:7/7passed, yielding4reported finding groups and5
  observation groups from9source occurrences. Duplicating the six scan records
  with distinct replay identities retains18sources in the same9groups.
- Replay caught a collector regression introduced by JSON value redaction:
  converting CR/CRLF inside SQLMap's console string invalidated its recorded
  digest. The fix retains exact line endings when no sensitive text changes;
  actual secret redaction never silently rewrites an embedded digest. Two
  targeted regressions and the original archived SQLMap sources verify this.
- A fresh actual SQLMap/Celery regression on Kali passed10/10cases with confirmed
  cleanup after this fix. Evidence:stage8-sqlmap-regression-20260928.json;
  runtime20260928T133617375051Z-2400b9ca. The complete suite passed735tests
  on Kali(no skips,50.60s) and730on Windows(5Linux skips,121.07s). Those5cases
  ran on Kali. Ruff passed both; final Linux replay7/7passed. Browser E2E remains
  scheduled forstage10. Fullsuite/replay runtime20260928T133738147381Z-25bcbf7f.

Archived replay SHA256:
`c653e9848d56d2c94612a402688ef8cc5396ccec718f288ed37d81c442e1dd53`.
Actual SQLMap regression evidence SHA256:
`1c51d940b5cf94f0869677eb8ef6ffe359175fa540be9e9b053379c8c6519661`.
