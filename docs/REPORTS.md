# Saved HTML and PDF reports

Stage 9 report acceptance: **PASSED**, 2026-09-28. Both Windows and Kali passed
all seven offline report cases. The Kali regression suite passed 794 tests with
no skips in 66.99 seconds; Windows passed 787 with seven Linux-only skips in
148.02 seconds. All seven skipped cases ran on Kali. Ruff passed on both.
Full results are recorded in [TEST_RESULTS.md](TEST_RESULTS.md).

## Create and download a report

Open an assessment, choose **Reports**, select 1-20 completed or stopped scans
from the displayed selection page, choose **HTML** or **PDF**, then click
**Create report**. Running and queued scans cannot be selected. At least one
ended execution is required; a scan with no evidence remains explicitly empty.

The authenticated report detail page shows the saved evidence and offers its
format-specific download. Report creation reads saved records and never starts
a scanner. Each report keeps an immutable version-2 snapshot and explicit
`REPORT_SCANS` membership. Later assessment edits, retries and new scans do not
change the snapshot or downloaded bytes. Existing version-1 HTML snapshots and
their original files remain readable; the PDF renderer also supports the
version-1 structure without inventing grouped counts.

Both formats preserve assessment scope, timestamps, tool/profile/parser versions,
execution states, separate security conclusions, partial or missing evidence,
source identifiers and digests, classifications, confidence, recommendations,
limitations and redacted logs. Raw recorded totals are separate from exact
grouped totals. Every source occurrence remains traceable. Findings are not
automatically confirmed vulnerabilities, and non-detection does not establish
general target security.

## Rendering and storage limits

HTML is an offline document with escaped text and no external resources. PDF
uses ReportLab 5.0.1 and its embedded bundled Vera fonts, with headers, page
numbers and safe wrapping of long evidence and logs. No source text is interpreted
as markup, an image, an active URL or an executable PDF action.

PDF output uses English typography. Unsupported glyphs, bidirectional-script
characters, control characters and typographic dashes appear as explicit
`[U+XXXX]` code-point markers. Display line endings are normalized; original
Unicode text remains in the saved snapshot and HTML. This is a documented
display limitation, not full Arabic shaping support.

The snapshot limit is 4 MiB; either downloaded artifact is limited to 8 MiB.
PDF has a 200-page limit. Evidence is not silently truncated by the renderer:
exceeding a known bound rejects creation and asks for fewer scans. Captured logs
may already be partial because execution-time limits applied. Other rendering
or storage failures leave no new report or artifact; existing files are preserved.

Downloads require a local authenticated session. Creation requires CSRF and
same-assessment selection. Application-generated UUID filenames, private storage,
regular-file/symlink/hardlink checks and SHA-256 verification protect downloads.
Tests cover authentication, CSRF, path traversal, altered stored bytes, rollback
and persistence after reopening the application.

## Verified artifacts

The offline harness replays six original archived records from Nmap, Nikto,
SQLMap and Hydra. It performs no new scans and leaves the original archives
unchanged. Its report retains four findings, five observations and nine source
occurrences. Synthetic empty and long cases are clearly labelled layout tests.

| Artifact | Verified pages | Purpose |
| --- | ---: | --- |
| [Actual-source replay PDF](evidence/stage9-actual-source-replay.pdf) | 18 | Six archived executions from four tools |
| [Synthetic long PDF](evidence/stage9-synthetic-long.pdf) | 12 | Long evidence/logs, partial and missing states |
| [Synthetic empty PDF](evidence/stage9-synthetic-empty.pdf) | 2 | Ended execution with no evidence |

The corresponding [actual-source HTML report](evidence/stage9-actual-source-replay.html)
is also preserved. [Windows](evidence/stage9-windows-20260928.json) and
[Kali](evidence/stage9-kali-20260928.json) each passed 7/7 cases: six-scan HTML/PDF
creation; source hashes and membership; long partial/missing records; empty
evidence; protected access; immutable snapshots/bytes after restart; and unchanged
original archives. The recorded timings measure report creation only.

The separate [PDF quality record](evidence/stage9-pdf-qa-20260928.json) verifies
all 39 expected text canaries, no characters outside page bounds, and no active
actions or annotations in the three retained PDFs. Poppler rendered all 32 pages;
all were inspected in six contact sheets, with full-page checks of actual pages
1 and 9 and long-case page 6. No clipping, overlap or broken pagination was
observed. The earlier harness JSON deliberately leaves its own extraction/visual
fields `NOT_RUN`; this later quality record supplies those completed checks.

Stage 10 subsequently passed an actual isolated Edge journey with new four-tool
lab scans, single/multiple HTML/PDF creation and repeated downloads. See
[STAGE10_VERIFICATION.md](STAGE10_VERIFICATION.md). Its two downloaded PDFs contain
28 pages in total and received separate visual review. Replay and PDF inspection
remain distinct from new live scans or a broader security assessment.
