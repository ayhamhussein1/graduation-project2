"""Passive, bounded PDF rendering from an already saved report snapshot.

Only bundled ReportLab fonts are read. No evidence files, URLs, images or Flask
state are accessed. Unsupported text is made explicit instead of silently lost.
"""

import io
import json
import threading
import unicodedata
from functools import lru_cache
from pathlib import Path
from xml.sax.saxutils import escape

import reportlab
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFError, TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
from reportlab.platypus.doctemplate import LayoutError

MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_PDF_BYTES = 8 * 1024 * 1024
MAX_PAGES = 200
_FONT_LOCK = threading.Lock()
_NAVY = colors.HexColor("#183340")
_TEAL = colors.HexColor("#087e83")
_GREY = colors.HexColor("#50636d")
_FONT = "ToolkitReportVera"
_BOLD = "ToolkitReportVeraBold"
_TEXT_CHUNK = 1800


class PDFLimitError(ValueError):
    """Known input, output or pagination bound exceeded; safe for a fixed UI message."""


@lru_cache(maxsize=1)
def _fonts():
    with _FONT_LOCK:
        directory = Path(reportlab.__file__).resolve().parent / "fonts"
        try:
            regular = TTFont(_FONT, str(directory / "Vera.ttf"))
            bold = TTFont(_BOLD, str(directory / "VeraBd.ttf"))
            pdfmetrics.registerFont(regular)
            pdfmetrics.registerFont(bold)
            pdfmetrics.registerFontFamily(
                _FONT, normal=_FONT, bold=_BOLD, italic=_FONT, boldItalic=_BOLD
            )
        except (OSError, ValueError, TTFError) as exc:
            raise ValueError("Bundled PDF fonts are unavailable; no report was rendered.") from exc
        return frozenset(regular.face.charWidths) & frozenset(bold.face.charWidths)


def _display(value):
    if value is None or value == "":
        return "Not recorded"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, list | tuple):
        return ", ".join(_display(item) for item in value) or "None recorded"
    if isinstance(value, str | int | float):
        return str(value)
    raise ValueError("The saved report contains an unsupported display value.")


def _safe_text(value, supported):
    source = _display(value).replace("\r\n", "\n").replace("\r", "\n")
    output = []
    for character in source:
        point = ord(character)
        if character == "\n":
            output.append(character)
        elif (
            point not in supported
            or unicodedata.category(character).startswith("C")
            or unicodedata.bidirectional(character) in {"R", "AL", "AN"}
            or character in "\u2010\u2011\u2012\u2013\u2014\u2015\u2212"
        ):
            output.append(f"[U+{point:04X}]")
        else:
            output.append(character)
    return "".join(output)


def _styles():
    body = ParagraphStyle(
        "Body",
        fontName=_FONT,
        fontSize=9,
        leading=13,
        textColor=_NAVY,
        alignment=TA_LEFT,
        spaceAfter=6,
        splitLongWords=True,
        allowWidows=0,
        allowOrphans=0,
    )
    return {
        "body": body,
        "title": ParagraphStyle(
            "Title",
            parent=body,
            fontName=_BOLD,
            fontSize=23,
            leading=29,
            spaceAfter=12,
            keepWithNext=True,
        ),
        "heading": ParagraphStyle(
            "Heading",
            parent=body,
            fontName=_BOLD,
            fontSize=14,
            leading=19,
            textColor=_TEAL,
            spaceBefore=14,
            spaceAfter=8,
            keepWithNext=True,
        ),
        "subheading": ParagraphStyle(
            "Subheading",
            parent=body,
            fontName=_BOLD,
            fontSize=10.5,
            leading=15,
            spaceBefore=9,
            spaceAfter=6,
            keepWithNext=True,
        ),
        "meta": ParagraphStyle(
            "Metadata", parent=body, fontSize=8, leading=11, textColor=_GREY, spaceAfter=5
        ),
        "evidence": ParagraphStyle(
            "Evidence",
            parent=body,
            fontSize=8,
            leading=11,
            leftIndent=8,
            rightIndent=8,
            spaceBefore=3,
            spaceAfter=5,
            backColor=colors.HexColor("#f2f6f7"),
            borderPadding=5,
        ),
        "notice": ParagraphStyle(
            "Notice",
            parent=body,
            fontName=_BOLD,
            fontSize=9,
            leading=13,
            leftIndent=8,
            rightIndent=8,
            borderPadding=7,
            backColor=colors.HexColor("#e8f3f3"),
            spaceBefore=5,
            spaceAfter=10,
        ),
    }


class _Story:
    def __init__(self):
        self.supported = _fonts()
        self.styles = _styles()
        self.items = []

    def text(self, value, style="body", label=None):
        text = _safe_text(value, self.supported)
        # Bounded paragraphs split normally across pages. Long tokens can wrap;
        # all characters remain present, including the end of lengthy logs.
        chunks = [text[index : index + _TEXT_CHUNK] for index in range(0, len(text), _TEXT_CHUNK)]
        for index, chunk in enumerate(chunks):
            safe = escape(chunk).replace("\n", "<br/>")
            if label and index == 0:
                safe = f"<b>{escape(_safe_text(label, self.supported))}:</b> " + safe
            selected = self.styles[style]
            if style in {"title", "heading", "subheading"} and len(chunks) > 1:
                selected = self.styles["body"]
            self.items.append(Paragraph(safe, selected))

    def heading(self, title):
        self.text(title, "heading")

    def field(self, label, value):
        self.text(value, "body", label)


def _mapping(value, label):
    if not isinstance(value, dict):
        raise ValueError(f"The saved report {label} is invalid.")
    return value


def _entries(value, label):
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError(f"The saved report {label} is invalid.")
    return value


def _provenance(story, value):
    provenance = _mapping(value, "source identity")
    for key, label in (
        ("format", "Source format"),
        ("sha256", "Source SHA-256"),
        ("redacted", "Source redacted"),
        ("synthetic", "Synthetic source"),
    ):
        if key in provenance:
            story.field(label, provenance[key])


def _classification(story, item):
    for key, label in (
        ("target", "Target"),
        ("location", "Location"),
        ("category", "Category"),
        ("severity", "Severity"),
        ("severity_basis", "Severity basis"),
        ("confidence", "Confidence"),
        ("verification_status", "Verification status"),
        ("recommendation", "Recommendation"),
        ("references", "References (plain text)"),
    ):
        if key in item:
            story.field(label, item[key])


def _raw_records(story, scan, name, heading):
    items = _entries(scan.get(name, []), "evidence records")
    if not items:
        return
    story.text(heading, "subheading")
    for index, item in enumerate(items, 1):
        story.text(f"{index}. {_display(item.get('title'))}", "subheading")
        _classification(story, item)
        for key, label in (
            ("tool_name", "Tool"),
            ("tool_version", "Observed tool version"),
            ("source_id", "Source identifier"),
            ("observed_at", "Observed at"),
            ("source_identifiers", "Additional source identifiers"),
        ):
            if key in item:
                story.field(label, item[key])
        story.text(item.get("evidence"), "evidence", "Evidence")


def _review(story, review):
    review = _mapping(review, "common result review")
    counts = _mapping(review.get("counts", {}), "common result counts")
    story.heading("Common result review")
    story.text(
        "Unique groups are separate from raw recorded totals. Exact duplicates are grouped "
        "only when their scope, kind and classification agree; every source occurrence remains "
        "traceable. Full evidence is reproduced in the selected execution sections below.",
        "meta",
    )
    for key, label in (
        ("findings", "Unique finding groups"),
        ("observations", "Unique observation groups"),
        ("occurrences", "Distinct source occurrences"),
    ):
        story.field(label, counts.get(key))
    groups = _entries(review.get("groups", []), "common result groups")
    if not groups:
        story.text("No common result groups are available for this selection.")
    for index, group in enumerate(groups, 1):
        story.text(
            f"Group {index} | {_display(group.get('kind'))} | {_display(group.get('title'))}",
            "subheading",
        )
        story.field("Group identity", group.get("id"))
        _classification(story, group)
        story.field("Source occurrences", group.get("occurrence_count"))
        for source in _entries(group.get("sources", []), "group sources"):
            story.text(f"Source from scan {_display(source.get('scan_id'))}", "subheading")
            for key, label in (
                ("source_id", "Source identifier"),
                ("tool_version", "Observed tool version"),
                ("scan_tool_version", "Recorded scan tool version"),
                ("observed_at", "Observed at"),
                ("execution_status", "Execution status"),
                ("conclusion", "Security conclusion"),
                ("partial", "Partial evidence"),
                ("parse_version", "Parser version"),
                ("source_identifiers", "Additional source identifiers"),
            ):
                if key in source:
                    story.field(label, source[key])
            _provenance(story, source.get("provenance", {}))
    unavailable = _entries(review.get("unavailable_scans", []), "unavailable scans")
    if unavailable:
        story.text("Unavailable or incomplete result review", "subheading")
        for item in unavailable:
            story.field(f"Scan {_display(item.get('scan_id'))}", item.get("reasons", []))


def _scan(story, scan):
    story.heading(f"Scan {_display(scan.get('id'))} | {_display(scan.get('tool_name'))}")
    if scan.get("synthetic") is True:
        story.text("SYNTHETIC TEST RECORD - not a real security scan.", "notice")
    target = _mapping(scan.get("target", {}), "execution target")
    profile = _mapping(scan.get("profile", {}), "execution profile")
    for label, value in (
        ("Tool version", scan.get("tool_version")),
        ("Fixed profile", scan.get("profile_name")),
        ("Execution target", target.get("address")),
        ("Target kind", target.get("kind")),
        ("Ports", target.get("ports", [])),
        ("Target path", target.get("path")),
        ("Execution status", scan.get("status")),
        ("Security conclusion", scan.get("conclusion")),
        ("Partial result", scan.get("partial")),
        ("Conclusion basis", scan.get("conclusion_basis")),
        ("Queued at", scan.get("queued_at")),
        ("Started at", scan.get("started_at")),
        ("Finished at", scan.get("finished_at")),
        ("Parser version", scan.get("parser_version")),
        ("Process exit code", scan.get("exit_code")),
        ("Runtime limit (seconds)", profile.get("timeout_seconds")),
    ):
        story.field(label, value)
    if scan.get("failure_reason"):
        story.field("Execution note", scan["failure_reason"])
    if scan.get("partial") is True or scan.get("status") != "completed":
        story.text(
            "Incomplete execution or partial evidence cannot establish a clean target.", "notice"
        )
    _provenance(story, scan.get("provenance", {}))
    _raw_records(story, scan, "findings", "Reported findings")
    _raw_records(story, scan, "observations", "Service and test observations")
    _raw_records(
        story, scan, "recorded_evidence", "Other recorded evidence (legacy kind unavailable)"
    )
    if not any(scan.get(key) for key in ("findings", "observations", "recorded_evidence")):
        story.text("No interpreted evidence records are stored for this execution.")
    story.text("Redacted, bounded process log", "subheading")
    story.text(scan.get("redacted_log") or "No output was captured.", "evidence")


def render_pdf(snapshot, report_id):
    """Return a passive PDF, or raise ValueError without creating a partial artifact."""
    if type(report_id) is not int or not 1 <= report_id < 2**63:
        raise ValueError("A valid saved report identifier is required.")
    try:
        encoded = json.dumps(snapshot, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if len(encoded) > MAX_SNAPSHOT_BYTES:
            raise PDFLimitError("The saved report exceeds the PDF snapshot limit.")
        snapshot = json.loads(encoded)  # No mutation of the persisted JSON graph.
    except (TypeError, RecursionError, UnicodeError) as exc:
        raise ValueError("The saved report snapshot is invalid.") from exc
    snapshot = _mapping(snapshot, "snapshot")
    if type(snapshot.get("version")) is not int or snapshot["version"] not in (1, 2):
        raise ValueError("The saved report snapshot version is unsupported.")
    assessment = _mapping(snapshot.get("assessment"), "assessment")
    scans = _entries(snapshot.get("scans"), "scans")
    counts = _mapping(snapshot.get("counts", {}), "recorded totals")
    limitations = snapshot.get("limitations", [])
    if not isinstance(limitations, list) or any(not isinstance(item, str) for item in limitations):
        raise ValueError("The saved report limitations are invalid.")
    story = _Story()
    story.text("ASSESSMENT REPORT", "meta")
    story.text(assessment.get("name"), "title")
    story.field("Saved report", report_id)
    story.field("Snapshot version", snapshot["version"])
    story.field("Created at", snapshot.get("created_at"))
    if snapshot.get("contains_synthetic") is True:
        story.text(
            "CONTAINS SYNTHETIC TEST RECORDS. Marked entries are development fixtures, "
            "not real security scans.",
            "notice",
        )
    story.heading("Assessment scope")
    story.text(assessment.get("scope"))
    if assessment.get("description"):
        story.field("Purpose", assessment["description"])
    story.heading("Raw recorded totals")
    for key, label in (
        ("scans", "Selected executions"),
        ("findings", "Recorded findings"),
        ("observations", "Recorded observations"),
        ("recorded_evidence", "Other evidence records"),
        ("partial", "Partial results"),
        ("without_result", "Scans without a stored conclusion"),
    ):
        story.field(label, counts.get(key))
    story.text(
        "These totals count stored records before deduplication. Open services are "
        "observations, not automatically vulnerabilities.",
        "meta",
    )
    if snapshot["version"] == 2:
        _review(story, snapshot.get("review"))
    else:
        story.text(
            "Legacy snapshot version 1 has no saved common-result grouping. "
            "Raw evidence and original counts are preserved without reconstructing it.",
            "notice",
        )
    story.heading("Selected executions and original evidence")
    if not scans:
        story.text("No execution records are included in this saved snapshot.")
    for scan in scans:
        _scan(story, scan)
    story.heading("Limitations and interpretation")
    for index, limitation in enumerate(limitations, 1):
        story.text(f"{index}. {limitation}")
    story.text(
        "This immutable snapshot covers only its selected records. Execution status is "
        "separate from a security conclusion; non-detection is limited to the performed "
        "test. Redacted logs may be incomplete because capture limits applied at execution."
    )
    story.text(
        "PDF text uses embedded bundled Vera fonts. Characters outside the supported "
        "glyph set, bidirectional script characters, control characters and typographic "
        "dashes are shown as [U+XXXX] code-point markers. Line endings are normalized "
        "for display. Source identifiers and SHA-256 values refer to the saved evidence. "
        "References are passive text, never active links.",
        "meta",
    )
    story.text(
        "No report text is silently truncated. If pagination or output exceeds the "
        "document limit, rendering fails and a smaller selection is required.",
        "meta",
    )
    story.items.append(Spacer(1, 4))
    output = io.BytesIO()

    def page(canvas, document):
        if document.page > MAX_PAGES:
            raise PDFLimitError(f"The PDF exceeds {MAX_PAGES} pages. Choose fewer scans.")
        canvas.saveState()
        canvas.setFillColor(_NAVY)
        canvas.setFont(_BOLD, 8)
        canvas.drawString(48, A4[1] - 29, "PENETRATION TESTING TOOLKIT")
        canvas.setFillColor(_GREY)
        canvas.setFont(_FONT, 8)
        canvas.drawRightString(A4[0] - 48, A4[1] - 29, f"Saved report {report_id}")
        canvas.setStrokeColor(_TEAL)
        canvas.setLineWidth(0.6)
        canvas.line(48, A4[1] - 38, A4[0] - 48, A4[1] - 38)
        canvas.setFillColor(_GREY)
        canvas.drawString(48, 25, "Authorized laboratory evidence | Immutable snapshot")
        canvas.drawRightString(A4[0] - 48, 25, f"Page {document.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=48,
        leftMargin=48,
        topMargin=52,
        bottomMargin=44,
        title=f"Assessment report {report_id}",
        author="Penetration Testing Toolkit",
        subject="Saved authorized laboratory evidence",
        pageCompression=1,
    )
    try:
        document.build(story.items, onFirstPage=page, onLaterPages=page)
    except (LayoutError, OverflowError) as exc:
        raise ValueError(
            "The saved evidence cannot fit safely in this PDF. Choose fewer scans."
        ) from exc
    content = output.getvalue()
    if len(content) > MAX_PDF_BYTES:
        raise PDFLimitError("The PDF exceeds its 8 MiB output limit. Choose fewer scans.")
    return content
