# User guide

The toolkit organizes actual executions against its explicitly approved,
isolated teaching lab. It is a local application with one private account.
New installations have no approved targets or enabled scan profiles.

For the prepared Windows-to-Kali workspace, keep the existing SSH tunnel open
and visit [the local application](http://127.0.0.1:5000). The browser runs on
Windows; the application and tools run as an ordinary account on Kali.
Use [runtime instructions](RUNTIME.md) if the application is stopped, or
[Kali installation](INSTALL_KALI.md) for a new installation. Do not repeat
account setup for the existing instance.

The screenshots below are unmodified evidence from the actual stage-10 browser
journey. Magenta masks hide account/input fields. IDs, dates and counters belong
to that run and will differ in another workspace. See the
[browser verification record](STAGE10_VERIFICATION.md) for their provenance.

## 1. Sign in and check readiness

Enter the privately supplied **Username** and **Password**, then select
**Sign in to workspace**. There is no default password. Do not include account
credentials in assessment text, screenshots or reports.

![Actual sign-in screen after logout; account inputs are masked](evidence/stage10-browser/20-logged-out.png)

The navigation contains **Dashboard**, **Assessments**, **History** and
**Environment**. Results and reports are reached through their assessment.
The dashboard counts saved records; opening it does not run a scan.

Open **Environment** to check **Enabled fixed profiles**, **Approved target
entries** and any **Configured profile errors**. The full built-in lab has six
approved target entries and four profiles: `nmap-connect`, `nikto-web`,
`sqlmap-get` and `hydra-ssh`. Tool availability alone does not prove readiness.
If profiles are unavailable, ask the operator to follow the documented lab
setup; do not add arbitrary targets or edit the private configuration by guesswork.

## 2. Create an assessment and record targets

Choose **Create assessment** from Dashboard, or open **Assessments**. Fill in
**Assessment name**, optional **Description**, and required **Scope description**;
select **Create assessment**. For example:

> Name: Academic lab review — your date
>
> Scope: Only project-created isolated namespace services: network TCP
> 18080/18081, HTTP root and the two SQL scenarios, and SSH 18022/18023.
> Host, LAN and public services are excluded.

Scope text documents the exercise; it does not authorize a target. On the
assessment page, use **Add target** and enter the following exact values only
after the operator has enabled the full built-in lab. Labels are descriptive
names you may choose.

| Suggested target label | Target type | Address | Ports | Compatible fixed profile |
| --- | --- | --- | --- | --- |
| Nmap lab inventory | Network service | `127.0.0.1` | `18080,18081` | `nmap-connect` |
| Nikto lab web | Web service | `http://127.0.0.1:18080/` | `18080` | `nikto-web` |
| SQL vulnerable | Web service | `http://127.0.0.1:18080/sql/vulnerable` | `18080` | `sqlmap-get` |
| SQL fixed | Web service | `http://127.0.0.1:18080/sql/fixed` | `18080` | `sqlmap-get` |
| SSH known candidate | SSH service | `127.0.0.1` | `18022` | `hydra-ssh` |
| SSH list exhaustion | SSH service | `127.0.0.1` | `18023` | `hydra-ssh` |

Select **Save target** for each entry. An **Allowlist match** badge and compatible
profile form should appear. Saving a target neither runs a scan nor extends the
allowlist. Enter the complete web path without adding a query string; the SQL
helper supplies its fixed GET parameter. Hostnames, address ranges and custom
command options are not supported.

These loopback addresses identify services inside a fresh isolated network
namespace created for each execution. They do not authorize scanning Windows,
Kali host services, a LAN or the public Internet. SQL testing is detection-only.
Hydra tests three generated candidates against a temporary lab SSH service,
one connection at a time, with no shell access or user-supplied credential list.
See [laboratory boundaries](LAB.md).

![Actual assessment after all six exact targets were saved](evidence/stage10-browser/05-six-targets.png)

## 3. Start, monitor and cancel

In a target card, choose its **Fixed scan profile**, then select
**Start scan for [target label]** once. The application opens its saved scan
record. Only one job may be active across the workspace; another submission
while it is active is rejected. Wait for that job to end before starting the next.

Execution normally moves from `queued` to `running` to a terminal state. A short
execution may finish before you see every transition. **Live status** polls the
saved record about once per second while active, showing **Last refresh** and
**Log cursor**. There is no percentage estimate. The page reloads when the
execution ends so its saved conclusion and evidence appear. **Captured output**
is redacted and bounded; it is not a complete raw transcript.

To stop an active job, select **Request cancellation** and wait for the worker
to confirm the terminal state. “Cancellation requested” is not confirmation
that the process has stopped. Closing a tab or losing the tunnel does not cancel
a job. Reopen the scan through **History** to inspect the saved state.

On a connection error, the page retains its last saved update and retries; do
not interpret that stale display as a completed scan. If access can no longer
be verified, reload and sign in again. With JavaScript disabled, reload manually.

![Actual Nmap execution after cancellation was confirmed](evidence/stage10-browser/06-cancelled-nmap.png)

## 4. Interpret execution and security separately

| Display | Meaning |
| --- | --- |
| `completed` | The execution finished. Read its separate security conclusion. |
| `failed`, `timed out`, `interrupted`, `cancelled` | Execution failed or stopped. Read the execution note and any partial-evidence warning. |
| `detected` | The parser recorded a supported finding with evidence; read its scope, severity basis and verification status. |
| `not detected` | This bounded test did not detect the condition. It does not establish overall security. |
| `inconclusive` | The available execution/evidence cannot support a definite conclusion. |
| `not tested` | No vulnerability conclusion was tested; Nmap inventory uses this conclusion even when execution completes. |
| No conclusion stored / partial evidence | Evidence is missing or incomplete. An empty finding list is not a clean result. |

Read **Security conclusion**, its explanation, **Parser version**, source IDs
and **Output SHA-256**. **Observations** include port properties and bounded
non-detection. They remain separate from **Reported findings**. A reported
finding is not automatically a confirmed vulnerability, and the application
does not invent a CVSS score.

## 5. Reopen and filter evidence

**History** shows saved executions across assessments, 25 per page. Within an
assessment, **Scan history → View all** narrows the scope to that assessment.
Use **Tool**, **Execution status**, **Security conclusion** and **Text search**,
then **Apply filters**. History filters search all saved records in the selected
scope before pagination. Text search is literal, up to 160 characters; `%` and
`_` are ordinary characters. **Clear filters** keeps an assessment restriction.

![Actual history filtered to SQLMap non-detection](evidence/stage10-browser/13-history-filter.png)

From the assessment, select **Review findings and observations**. **Results
review** groups matching saved evidence while preserving each source occurrence.
Its **Tool**, **Severity**, **Evidence type** and **Text search** filters apply
only to the current page of 50 scans. Counts are page totals before filters,
not assessment-wide unique vulnerability totals. Use the next/previous page
controls to review older or later scans.

Expand a source beneath an item to inspect its execution, conclusion basis,
tool/parser versions, source identity and output hash. **Open source scan [ID]**
returns to the original execution. Missing, failed and partial records remain
visible in **Execution and evidence limitations**, even if filters hide groups.

![Actual page totals: four finding groups, five observation groups and nine source occurrences](evidence/stage10-browser/14-results-totals.png)

## 6. Create and download a frozen report

Open **Select scans / view reports** in the assessment. Select 1–20 ended scans
from the displayed selection page, choose **Report format** as **HTML · offline
document** or **PDF · printable document**, then select **Create report**.
Choose one scan for a single-scan report or several for a combined report.
All selected scans must belong to this assessment. Running/queued scans and
an empty selection are not eligible; stopped scans may be included with their
limitations explicitly preserved. Selection applies to the current page.

The report freezes those records, source IDs, execution states, conclusions,
classifications, evidence and counts. Later scans or source changes do not
update it. To capture newer evidence, create another report. Saved reports are
listed under **Saved reports**.

The report page previews its saved evidence; **Download HTML** or **Download PDF**
retrieves the original artifact after an integrity check. The page also shows
its SHA-256. The preview is not the PDF page layout. Downloads require login;
downloaded copies remain readable offline and must be handled as assessment data.

![Actual multi-scan PDF report preview and Download PDF control](evidence/stage10-browser/19-report-multi-pdf.png)

PDF output is limited to 200 pages and 8 MiB; choose fewer scans if the layout
limit is reached. Its embedded font does not provide Arabic shaping:
Arabic/bidirectional or unsupported characters appear as `[U+XXXX]` code-point
markers. HTML preserves the original Unicode text. See [report behavior](REPORTS.md).

## 7. Sign out and handle problems

Select **Sign out**. Protected pages require a new login, including other tabs
using that session. A new successful login also invalidates older sessions for
the local account. Sign-out does not delete records or cancel a running scan.

| Symptom | Next action |
| --- | --- |
| Local page unavailable | Check the existing tunnel and operator-managed runtime using [RUNTIME.md](RUNTIME.md). Do not expose a public listener. |
| No compatible profile / target rejected | Compare the exact type, address, path and ports with the approved table; check Environment. |
| Another job is active | Open its saved record, wait or request cancellation; do not keep submitting. |
| Failed scan / missing or partial evidence | Read its saved execution note. Keep the failure in history and resolve the cause before a new attempt. |
| Cancellation stays pending or cleanup is uncertain | Ask the operator to inspect the recorded process ownership; never clear an active slot by editing the database. |
| Expired access or form rejection | Reload the local page and sign in again; do not bypass CSRF or Origin checks. |
| Too many failed sign-ins | Wait for the displayed one-minute lockout and check the privately supplied credentials. |

For a presentation using the verified records or a fresh approved exercise,
follow the [academic demonstration](DEMO.md).
