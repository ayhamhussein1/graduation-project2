# Academic demonstration

This demonstration shows scope approval, actual tool execution, evidence
interpretation and immutable reports. Use the existing local account privately,
the prepared Kali runtime and the already configured SSH tunnel. Open
[the local application](http://127.0.0.1:5000) in the Windows browser.
Setup and recovery are in [RUNTIME.md](RUNTIME.md); exact form inputs are in
[USER_GUIDE.md](USER_GUIDE.md). No terminal commands are required during the
normal UI journey.

## Choose the presentation scope

- **Short presentation:** review the saved actual stage-10 assessment and
  demonstrate a fresh Nmap scan in a new assessment. Show the stored SQLMap and
  Hydra contrasts as earlier executions, with their original timestamps.
- **Full live presentation:** create a new assessment, add all six approved
  targets from the user guide, and submit the six fixed-profile scans
  sequentially. Display each actual outcome; do not substitute archived results
  if a fresh run fails.

Only the built-in ephemeral namespace services are in scope. Their
`127.0.0.1` is separate from the host. Real installed tools run against those
deliberately constructed lab services. This is actual laboratory evidence;
parser/layout fixtures labelled `SYNTHETIC` or `TEST_ONLY` are separate test data
and must never be presented as executed scans.

## Presentation sequence

1. **Introduce scope.** Sign in privately, show **Environment**, and identify the
   four enabled profiles and six approved target entries. Explain that this
   diagnostic page runs no scans and that a private IP alone is not approval.
2. **Create a workspace.** In **Assessments**, create `Academic demonstration —
   your date`, record the isolated scope and purpose, and save the chosen exact
   target entries from the user guide. Show that saving targets has created no
   scan results. Reuse existing records for review without deleting or resetting
   earlier evidence.
3. **Run the selected exercise.** Choose the compatible **Fixed scan profile**
   and select **Start scan for [target label]** once. Show the saved scan ID,
   execution state, refresh time and bounded output. Wait for a terminal state
   before submitting another target. Short jobs can finish before every state
   is visible; never claim an unobserved transition was demonstrated.
4. **Explain the result.** Read the security conclusion and its basis separately
   from `completed`. For Nmap, show the open/closed port observations and
   `not tested`; an open port is not automatically a vulnerability. For the
   full presentation, compare the two SQL outcomes and the two SSH outcomes
   using their actual saved evidence.
5. **Trace and filter.** Open the assessment's **Scan history → View all**.
   Apply **Tool = sqlmap** and **Security conclusion = not detected** to the
   full six-scenario assessment. Open the fixed SQL scan. Then use **Review
   findings and observations**, filter **Evidence type**, expand a source and
   show its scan link, version, source ID and SHA-256. Explain that history
   filters cover its saved scope, while results filters/grouping cover only
   the displayed 50-scan page.
6. **Freeze and download.** Select one ended scan and create an HTML or PDF
   report. Repeat with the selected completed scans for a multi-scan report,
   creating both formats if showing the complete reporting flow. Confirm the
   selected IDs, counts and limitations. Download the original files, reopen a
   saved report and explain that later executions do not change its snapshot.
   PDF Arabic text uses `[U+XXXX]` markers rather than Arabic shaping; use HTML
   to retain original Unicode text.
7. **Close the session.** Select **Sign out**, then try reopening History to
   demonstrate the login requirement. Saved records and report files remain.

For a brief talk, step 5 can use the previously saved actual assessment while
the new demonstration assessment contains only Nmap. State which records are
new and which are historical throughout the presentation.

## Optional actual cancellation demonstration

Use one additional Nmap submission in the approved lab. Wait until the scan is
`running` and **Captured output** contains `Starting Nmap`; then select
**Request cancellation**. Show the pending message and wait for the actual
terminal state. Read the resulting conclusion and partial-evidence notice;
a stopped scan cannot establish a clean target.

If the scan finishes before the cancellation click, report that live branch as
**NOT_RUN**. Keep the completed record. Do not alter the fixed profile, introduce
artificial delays or repeatedly launch scans to force a timing window. The
existing cancelled stage-10 record can be shown as an explicitly historical
example. UI status is not an independent process-list audit; stage-10 acceptance
also verified cleanup from the runtime records.

![Actual stage-10 Nmap cancellation, shown as historical evidence](evidence/stage10-browser/06-cancelled-nmap.png)

## Verified example in the existing instance

The saved stage-10 assessment was **assessment 3**. It contains a cancelled
Nmap execution **scan 3** and six completed executions **scans 4–9** below.
These identifiers locate this existing instance's evidence; they are not
defaults or expected IDs in a new installation.

| Existing scan | Fixed scenario | Actual security conclusion | Findings | Observations |
| --- | --- | --- | --- | --- |
| 4 | Nmap TCP 18080/18081 | `not_tested` | 0 | 2 |
| 5 | Nikto HTTP root | `detected` | 2 | 1 |
| 6 | SQLMap vulnerable GET scenario | `detected` | 1 | 0 |
| 7 | SQLMap fixed GET scenario | `not_detected` | 0 | 1 |
| 8 | Hydra SSH 18022, candidate accepted | `detected` | 1 | 0 |
| 9 | Hydra SSH 18023, list exhausted | `not_detected` | 0 | 1 |

The six completed records produced **four reported findings, five observations
and nine source occurrences**. These are observed acceptance-run counts, not
hardcoded output that every future scan is required to display. The SQL result
covers the fixed tested GET parameter only. SSH non-detection means none of the
three generated candidates was accepted; it does not establish credential
strength. Nikto's reported items retain their verification status and severity
basis instead of being promoted to confirmed vulnerabilities.

Existing **report 3 (HTML)** and **report 4 (PDF)** freeze scans 4–9. Reports 1
and 2 are the single-Nmap HTML/PDF examples. The report-4 PDF has 22 pages in this
recorded run; the browser report page is a data preview, not those PDF pages.

![Actual results page with distinct finding, observation and source counts](evidence/stage10-browser/14-results-totals.png)

The [primary evidence manifest](evidence/stage10-browser/evidence.json) records
the browser actions, scan/report IDs and download hashes. Original examples are
[multi-scan HTML](evidence/stage10-browser/report-3-1.html) and
[multi-scan PDF](evidence/stage10-browser/report-4-1.pdf).
[Runtime verification](evidence/stage10-browser-runtime-final-20260929.json)
records process cleanup, and [visual QA](evidence/stage10-browser-visual-qa.json)
records inspection of the screenshots and original PDF bytes. Magenta screenshot
masks hide account fields; scan evidence was not replaced with demonstration data.

## If the live demonstration cannot continue

Retain the actual failed, stopped or incomplete record and its explanation.
Show archived evidence only with its original date and an explicit statement
that the current live branch did not run or pass. Use [RUNTIME.md](RUNTIME.md)
for operator diagnosis. A connection problem, unavailable tool, empty result
or parser failure must never be described as a secure target or a successful scan.
