# Third-party software and attribution

This project supplies local orchestration, isolation, parsers, persistence, UI and
reports. It does not author or own Nmap, Nikto, SQLMap, Hydra, Redis, Python or the
other dependencies. Scanner binaries/databases and the virtual environment are
not included in the source handoff. Existing tools are invoked as separate local
processes under fixed laboratory profiles; their upstream rights still apply.

This inventory describes the **installed and tested versions**, checked on
2026-09-29. It is not a claim that every dependency has the same license or that
separate-process invocation removes licensing obligations. No license has been
chosen for the project's own source on the user's behalf. Public redistribution
or proprietary packaging is outside this local handoff and requires resolving
the applicable upstream terms, including SQLMap's explicit integration terms.

## Installed tools and services

The exact Debian/Kali package versions, copyright-file SHA-256 values and license
labels are retained in [the installed-system inventory](evidence/stage12-system-licenses.json).
The authoritative local notices are `/usr/share/doc/<package>/copyright`; these
also list component exceptions that a short table cannot reproduce.

| Component / observed tool version | Installed notice / upstream reference |
| --- | --- |
| Nmap 7.94SVN | Nmap Project / Nmap Software LLC; installed notice identifies **NPSL-0.94**, with additional component notices. Read the [Nmap license](https://nmap.org/npsl/); do not treat it as an unrestricted generic GPL package. |
| Nikto 2.5.0 | Chris Sullo/CIRT; program GPL version 2 only. Its databases have separate restrictive CIRT terms and are not independently bundled here. See the [versioned source](https://github.com/sullo/nikto/tree/2.5.0) and installed `nikto/copyright`, especially `program/databases/*`. |
| SQLMap 1.8.7#stable | SQLMap developers; GPL version 2 or later **with clarifications/exceptions**. Its [versioned license](https://github.com/sqlmapproject/sqlmap/blob/1.8.7/LICENSE) expressly discusses programs that execute SQLMap and parse its results, so this adapter must not be advertised as automatically exempt from those terms. |
| THC Hydra 9.5 | Van Hauser/THC and contributors; AGPL-3.0 with OpenSSL exception, plus per-file exceptions in the installed notice. [Versioned upstream license](https://github.com/vanhauser-thc/thc-hydra/blob/v9.5/LICENSE). |
| Redis server 7.0.15 | Installed Redis server notice: BSD-3-clause, with component-specific licenses. This statement concerns **7.0.15**, not later Redis releases. [Versioned upstream notice](https://github.com/redis/redis/blob/7.0.15/COPYING). The Python `redis` client is a separate dependency. |
| System Paramiko 3.4.0 | Robey Pointer, Jeff Forcier and contributors; installed `python3-paramiko/copyright`: LGPL-2.1. Used only by the dedicated synthetic SSH fixture. [Upstream project](https://www.paramiko.org/). |

## Python application and test dependencies

All 42 pinned entries in [requirements.lock](../requirements.lock) were inspected
using the installed distribution metadata, without importing or executing those
packages. [The Python inventory](evidence/stage12-python-licenses.json) preserves
each version, declared license expression/text/classifier, installed license-file
paths and declared project URLs. A missing metadata field means absent metadata,
not absent obligations. Read the installed license files for complete terms.

Core examples are Flask/Jinja/Werkzeug and Celery (BSD-family), SQLAlchemy/Alembic
(MIT), Waitress (ZPL 2.1), ReportLab (BSD), and the Python Redis client (MIT).
The inventory also records distinct terms such as Pillow's MIT-CMU,
`typing_extensions` PSF-2.0 and `packaging`'s Apache-2.0 OR BSD-2-Clause. Do not
replace the inventory with a blanket license statement for the stack.

ReportLab's bundled Bitstream Vera fonts are embedded in generated PDFs. Their
copyright and permission notice is preserved verbatim in
[bitstream-vera-license.txt](licenses/bitstream-vera-license.txt), alongside this
handoff and its sample reports. The renderer uses Vera; the installed package's
other fonts are not a claim of support for Arabic shaping or right-to-left PDF
layout. See [report limits](REPORTS.md).

## Browser and operating environment

Microsoft Edge and Playwright are external test tools, not embedded application
assets. The accepted run used an isolated Playwright context in the locally
installed Edge; no personal browser profile is shipped. VirtualBox, Kali Linux,
OpenSSH and operating-system libraries remain separately installed components.
Original Word/PowerPoint reference documents retain their original attribution;
their presence does not transfer ownership to this project.

The delivered source contains no scanner engine, copied scanner database,
installed Python environment, SSH private key, account password or runtime DB.
Actual redacted laboratory outputs and clearly labelled synthetic parser/report
fixtures are retained as evidence; they do not imply authorship of upstream tools.
