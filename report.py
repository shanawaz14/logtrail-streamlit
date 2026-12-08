"""report.py - Exports (Phase 11) and the forensic report (Phase 12).

EVIDENCE vs OUTPUTS
    data/    = ORIGINAL EVIDENCE. LogTrail only ever reads from here.
    output/  = GENERATED analysis results (this module writes here).
    charts/  = GENERATED charts.

Before writing anything, export_all() and write_report() check that the output
folder is NOT the folder holding the evidence, so a mistake can never overwrite
evidence.

WORDING RULE for the report
    LogTrail is a DETECTION AID. The report says "flagged by the configured
    rule" and "detected suspicious activity". It never claims that an IP address
    or a person is confirmed to be malicious.
"""

import base64
import csv
import html
import json
import textwrap
from datetime import datetime
from pathlib import Path

from analysis import (
    overall_summary,
    per_ip_summary,
    targeted_usernames,
    top_attacking_ips,
)
from integrity import integrity_statement
from log_parser import TIMESTAMP_FORMAT

# Names of the files we generate.
FLAGGED_CSV_NAME = "flagged_ips.csv"
FLAGGED_JSON_NAME = "flagged_ips.json"
EVENTS_CSV_NAME = "parsed_events.csv"
REPORT_NAME = "forensic_report.txt"
HTML_REPORT_NAME = "forensic_report.html"
PDF_REPORT_NAME = "forensic_report.pdf"

# The columns of flagged_ips.csv, in the order a reader wants to see them.
FLAGGED_COLUMNS = [
    "ip", "severity", "burst_failures", "time_span_seconds",
    "burst_start", "burst_end", "targeted_usernames",
    "total_attempts", "failed_attempts", "successful_attempts",
    "first_seen", "last_seen", "success_after_burst",
]

# Fields in a flagged record that hold dates/times.
TIME_FIELDS = ("first_seen", "last_seen", "burst_start", "burst_end")

# A TUPLE of characters that make a spreadsheet treat a cell as a FORMULA.
FORMULA_STARTERS = ("=", "+", "-", "@")

# Wording used in the JSON file and the report: detection, not proof.
DETECTION_NOTE = (
    "These IP addresses were flagged by the configured detection rule. "
    "This is DETECTED SUSPICIOUS ACTIVITY, not confirmed malicious activity."
)


# ===========================================================================
# PART 1: EXPORTS (CSV and JSON)
# ===========================================================================

def ensure_output_folder(output_folder):
    """Create the output folder (and any missing parent folders) if needed.

    Raises OSError if the path exists but is a file, or cannot be created.
    """
    folder = Path(output_folder)
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def check_output_is_safe(output_folder, evidence_path):
    """Refuse to write into or below the folder that contains the evidence.

    Raises ValueError when the resolved output path is the evidence folder or
    any of its descendants, preventing generated files from entering evidence.
    """
    evidence_folder = Path(evidence_path).resolve().parent
    resolved_output = Path(output_folder).resolve()
    if resolved_output == evidence_folder or evidence_folder in resolved_output.parents:
        raise ValueError(
            "Output folder must be outside the evidence folder "
            f"({evidence_folder}). Choose a different output folder."
        )


def format_time(value):
    """Turn a datetime into text like '2026-03-15 11:15:20' (JSON/CSV cannot store datetimes)."""
    return value.strftime(TIMESTAMP_FORMAT)


def protect_csv_cell(value):
    """Defuse text that a spreadsheet could run as a formula.

    Usernames in a log are typed by whoever attempted the login - possibly an
    attacker. A username such as '=1+1' would become a live formula when the
    CSV is opened in Excel. A leading apostrophe turns it back into plain text.
    Anything that is not text (numbers, missing values) is returned unchanged.
    """
    if isinstance(value, str) and value.startswith(FORMULA_STARTERS):
        return "'" + value
    return value


def flagged_to_plain_rows(flagged):
    """Copy the flagged records, converting datetimes to text.

    The ORIGINAL records are not changed. Targeted usernames stay a list.
    """
    rows = []
    for record in flagged:
        row = dict(record)                       # a copy, so the original is untouched
        for field in TIME_FIELDS:
            row[field] = format_time(record[field])
        rows.append(row)
    return rows


def export_flagged_csv(flagged, output_folder):
    """Write flagged_ips.csv (one row per flagged IP). Returns the file path."""
    folder = ensure_output_folder(output_folder)
    file_path = folder / FLAGGED_CSV_NAME

    # newline="" is required by the csv module so Windows does not add blank lines.
    with open(file_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=FLAGGED_COLUMNS)
        writer.writeheader()
        for row in flagged_to_plain_rows(flagged):
            row["targeted_usernames"] = "; ".join(row["targeted_usernames"])  # list -> text
            safe_row = {}
            for column in FLAGGED_COLUMNS:
                safe_row[column] = protect_csv_cell(row[column])
            writer.writerow(safe_row)
    return file_path


def export_flagged_json(flagged, output_folder, metadata=None):
    """Write flagged_ips.json. Returns the file path.

    `metadata` is an optional dictionary of extra facts (evidence name, hash,
    settings...) stored at the top of the file, above the "flagged_ips" list.
    """
    folder = ensure_output_folder(output_folder)
    file_path = folder / FLAGGED_JSON_NAME

    payload = {}
    if metadata is not None:
        payload.update(metadata)                 # copy the extra facts in first
    payload["flagged_ips"] = flagged_to_plain_rows(flagged)

    with open(file_path, "w", encoding="utf-8") as json_file:
        json.dump(payload, json_file, indent=2)  # indent=2 makes it human-readable
    return file_path


def export_events_csv(events_table, output_folder):
    """Write parsed_events.csv from the pandas DataFrame. Returns the file path."""
    folder = ensure_output_folder(output_folder)
    file_path = folder / EVENTS_CSV_NAME

    safe_table = events_table.assign(username=events_table["username"].map(protect_csv_cell))
    safe_table.to_csv(file_path, index=False, encoding="utf-8")   # index=False: no row numbers
    return file_path


def export_all(events_table, flagged, output_folder, evidence_path, evidence_hash,
               threshold, window_seconds, analysis_time=None):
    """Run the safety check, then write all three exports.

    Returns a LIST of the three file paths. Raises ValueError if the output
    folder is the evidence folder (nothing is written in that case).
    """
    check_output_is_safe(output_folder, evidence_path)     # BEFORE writing anything

    if analysis_time is None:
        analysis_time = datetime.now()

    metadata = {
        "evidence_file": Path(evidence_path).name,
        "evidence_sha256_before_analysis": evidence_hash,
        "analysis_time": format_time(analysis_time),
        "detection_settings": {
            "failed_login_threshold": threshold,
            "time_window_seconds": window_seconds,
        },
        "note": DETECTION_NOTE,
    }

    return [
        export_flagged_csv(flagged, output_folder),
        export_flagged_json(flagged, output_folder, metadata),
        export_events_csv(events_table, output_folder),
    ]


# ===========================================================================
# PART 2: THE FORENSIC REPORT
# ===========================================================================

LINE_WIDTH = 70
THICK_LINE = "=" * LINE_WIDTH
THIN_LINE = "-" * LINE_WIDTH

# DICTIONARY: log format code -> readable name for the report.
LOG_FORMAT_NAMES = {
    "ssh": "SSH authentication log (sshd)",
    "web": "Web server login log (Apache style)",
}

# Show at most this many rejected lines individually.
MAX_REJECTED_SHOWN = 20

# Honest statements about what this tool can and cannot tell the investigator.
LIMITATIONS = [
    "LogTrail is a detection aid. A flagged IP address is suspicious according to "
    "the configured rule; this is not proof of malicious intent, and it does not "
    "identify who was responsible.",
    "Only the strongest burst of failed logins is reported for each IP address. "
    "An IP address with several separate bursts shows only the largest.",
    "Detection is per source IP address. Activity spread across many IP addresses "
    "may stay below the threshold, and many users behind one shared IP address "
    "(NAT) may be flagged together.",
    "Slow, low-rate guessing spread over a long period can fall outside the time "
    "window. Such activity is listed as an observation, not as a detection.",
    "'Successful login after the burst' means any later successful login from the "
    "same IP address in this file. It does not prove that an account was compromised.",
    "Lines that could not be parsed (listed above) were not analysed.",
    "Timestamps are used exactly as written in the log, with no time zone. The "
    "accuracy of the logging system's clock was not verified.",
    "The matching SHA-256 hashes show the evidence file was not modified during "
    "this analysis. They do not prove the file was authentic before it was received.",
]


def plural(count, word):
    """'1 attempt', '3 attempts', '0 seconds' - add an s unless the count is 1."""
    if count == 1:
        return f"{count} {word}"
    return f"{count} {word}s"


def wrap_item(first_prefix, text):
    """Wrap long text to the report width, as a LIST of lines.

    The first line starts with first_prefix (for example '1. '); the following
    lines are indented by the same amount so the text lines up neatly.
    """
    return textwrap.wrap(text, width=LINE_WIDTH, initial_indent=first_prefix,
                         subsequent_indent=" " * len(first_prefix))


def show_time(value):
    """Text for a datetime, or 'n/a' if there is none."""
    if value is None:
        return "n/a"
    return format_time(value)


def describe_finding(record, threshold, window_seconds):
    """One careful sentence (or two) describing a flagged IP address."""
    usernames = record["targeted_usernames"]

    text = (
        f"IP address {record['ip']} generated "
        f"{plural(record['burst_failures'], 'failed authentication attempt')} "
        f"within {plural(record['time_span_seconds'], 'second')} and targeted "
        f"{plural(len(usernames), 'username')}"
    )
    if usernames:
        text += f" ({', '.join(usernames)})"
    text += (
        f". This activity met or exceeded the configured brute-force threshold "
        f"({threshold} failed attempts within {window_seconds} seconds) and was "
        f"therefore flagged as {record['severity']} severity."
    )
    if record["success_after_burst"]:
        text += (
            " A successful login from the same IP address was also recorded after "
            "the burst. This may indicate that a guessed credential worked, but the "
            "log alone does not confirm it; the account should be reviewed."
        )
    return text


def find_slow_candidates(ip_summary, flagged, threshold):
    """IPs whose TOTAL failures reach the threshold but who were not flagged.

    These made enough failed attempts overall, but never enough within the time
    window - for example slow guessing spread over many minutes.
    """
    flagged_ips = {record["ip"] for record in flagged}
    # & means "and"; ~ means "not". Keep rows that reach the threshold AND are not flagged.
    mask = (ip_summary["failed_logins"] >= threshold) & ~ip_summary["ip"].isin(flagged_ips)
    return ip_summary[mask]


def count_rejected_by_type(rejected):
    """Count rejected lines per category, using a DICTIONARY.

    Reasons look like 'Invalid timestamp: ...', so the text before the colon
    is the category.
    """
    counts = {}
    for _line_number, reason, _text in rejected:
        category = reason.split(":")[0]
        counts[category] = counts.get(category, 0) + 1     # get(..., 0): start at 0
    return counts


# ---- one small function per section; each returns a LIST of text lines ----

def section_header(analysis_time):
    return [
        THICK_LINE,
        " LOGTRAIL - FORENSIC ANALYSIS REPORT",
        THICK_LINE,
        f"Report generated : {show_time(analysis_time)}",
        "",
        "IMPORTANT: This report lists DETECTED SUSPICIOUS ACTIVITY flagged by a",
        "configured rule. It is NOT confirmation of malicious activity. Findings",
        "are leads for further investigation, not proof of who did what.",
        "",
    ]


def section_evidence(evidence_path, log_format, analysis_time):
    path = Path(evidence_path)
    return [
        "1. EVIDENCE",
        THIN_LINE,
        f"Evidence file    : {path.name}",
        f"Location         : {path.resolve().parent}",
        f"Log format       : {LOG_FORMAT_NAMES.get(log_format, log_format)}",
        f"Analysis time    : {show_time(analysis_time)}",
        "",
    ]


def section_integrity(hash_before, hash_after):
    if hash_after is None:
        hash_after_text = "unavailable"
    else:
        hash_after_text = hash_after
    lines = [
        "2. EVIDENCE INTEGRITY (SHA-256)",
        THIN_LINE,
        f"Hash BEFORE analysis : {hash_before}",
        f"Hash AFTER analysis  : {hash_after_text}",
    ]
    lines += wrap_item("Result               : ", integrity_statement(hash_before, hash_after))
    lines.append("")
    return lines


def section_settings(threshold, window_seconds):
    return [
        "3. DETECTION SETTINGS",
        THIN_LINE,
        f"Failed-login threshold : {threshold}",
        f"Time window            : {window_seconds} seconds",
        f"Rule: an IP address is flagged when it has {threshold} or more failed logins",
        f"within any {window_seconds}-second period.",
        "Severity (checked in this order):",
        "  CRITICAL = a successful login from the same IP address after the burst",
        f"  HIGH     = {4 * threshold}+ failures in the window, or 3+ different usernames tried",
        f"  MEDIUM   = {2 * threshold}+ failures in the window",
        "  LOW      = flagged, but only just over the threshold",
        "",
    ]


def section_summary(summary, rejected):
    lines = [
        "4. SUMMARY OF EVENTS",
        THIN_LINE,
        f"Total events analysed  : {summary['total_attempts']}",
        f"Successful logins      : {summary['successful_logins']}",
        f"Failed logins          : {summary['failed_logins']} "
        f"({summary['failure_rate_percent']}% of events)",
        f"Unique IP addresses    : {summary['unique_ips']}",
        f"Unique usernames       : {summary['unique_usernames']}",
        f"Events without username: {summary['events_missing_username']}",
        f"First event            : {show_time(summary['first_event'])}",
        f"Last event             : {show_time(summary['last_event'])}",
        f"Lines rejected         : {len(rejected)} (not analysed, see section 8)",
        "",
    ]
    return lines


def section_flagged(flagged):
    lines = [
        "5. SUSPICIOUS IP ADDRESSES (flagged by the configured rule)",
        THIN_LINE,
    ]
    if not flagged:
        lines += ["No IP address met the detection rule.", ""]
        return lines

    lines.append(f"Flagged IP addresses: {len(flagged)}")
    lines.append("")
    for record in flagged:
        usernames = ", ".join(record["targeted_usernames"]) or "(none)"
        if record["success_after_burst"]:
            success_text = "YES"
        else:
            success_text = "no"
        lines += [
            f"[{record['severity']}] {record['ip']}",
            f"  Failed attempts in burst : {record['burst_failures']} within "
            f"{record['time_span_seconds']} seconds",
            f"  Burst period             : {show_time(record['burst_start'])} to "
            f"{show_time(record['burst_end'])}",
            f"  Targeted usernames       : {usernames}",
            f"  Total attempts           : {record['total_attempts']} "
            f"(failed {record['failed_attempts']}, successful {record['successful_attempts']})",
            f"  First / last observed    : {show_time(record['first_seen'])} / "
            f"{show_time(record['last_seen'])}",
            f"  Success after burst      : {success_text}",
            "",
        ]
    return lines


def section_top_ip_and_usernames(events_table, flagged):
    lines = ["6. MOST FAILED LOGINS AND TARGETED USERNAMES", THIN_LINE]

    top = top_attacking_ips(events_table, how_many=1)
    if top.empty:
        lines.append("IP address with the most failed logins: none (no failed logins)")
    else:
        top_ip = top.iloc[0]["ip"]
        top_count = int(top.iloc[0]["failed_logins"])
        severity_by_ip = {record["ip"]: record["severity"] for record in flagged}
        if top_ip in severity_by_ip:
            status = f"flagged, {severity_by_ip[top_ip]} severity"
        else:
            status = "not flagged by the rule"
        lines += wrap_item("", f"IP address with the most failed logins: {top_ip} "
                               f"({plural(top_count, 'failed login')}; {status})")

    lines.append("")
    lines.append("Usernames with the most failed logins:")
    usernames = targeted_usernames(events_table).head(5)
    if usernames.empty:
        lines.append("  (none)")
    for _index, row in usernames.iterrows():
        lines.append(f"  {row['username']:<20} {int(row['failed_logins'])}")
    lines.append("")
    return lines


def section_findings(events_table, flagged, threshold, window_seconds):
    lines = ["7. IMPORTANT FINDINGS", THIN_LINE]
    number = 1

    if not flagged:
        lines += wrap_item(f"{number}. ",
                           f"No IP address produced {threshold} or more failed logins within "
                           f"{window_seconds} seconds, so no IP address was flagged by the "
                           "configured rule. This does not prove that no malicious activity "
                           "occurred.")
        lines.append("")
        number += 1

    for record in flagged:
        lines += wrap_item(f"{number}. ", describe_finding(record, threshold, window_seconds))
        lines.append("")
        number += 1

    if not events_table.empty:
        slow = find_slow_candidates(per_ip_summary(events_table), flagged, threshold)
        for _index, row in slow.iterrows():
            observation = (
                f"Observation: IP address {row['ip']} made "
                f"{plural(int(row['failed_logins']), 'failed authentication attempt')} in total "
                f"between {show_time(row['first_seen'].to_pydatetime())} and "
                f"{show_time(row['last_seen'].to_pydatetime())}, but never {threshold} within "
                f"{window_seconds} seconds, so it was not flagged. Low-rate activity of this "
                "kind may still be worth manual review."
            )
            lines += wrap_item(f"{number}. ", observation)
            lines.append("")
            number += 1

    lines.append("Flagged IP addresses are leads for investigation. They are not proof of")
    lines.append("malicious intent, and the log alone cannot identify the person responsible.")
    lines.append("")
    return lines


def section_rejected(rejected):
    lines = ["8. REJECTED LINES (malformed or invalid, not analysed)", THIN_LINE]
    if not rejected:
        lines += ["None. Every non-blank line was parsed.", ""]
        return lines

    for category, count in count_rejected_by_type(rejected).items():
        lines.append(f"{category}: {count}")
    lines.append("")
    for line_number, reason, text in rejected[:MAX_REJECTED_SHOWN]:
        # {text[:80]!r} shows the text in quotes with any odd characters escaped,
        # so a hostile log line cannot disturb the layout of the report.
        lines.append(f"  line {line_number}: {reason}")
        lines.append(f"      text: {text[:80]!r}")
    hidden = len(rejected) - MAX_REJECTED_SHOWN
    if hidden > 0:
        lines.append(f"  ... and {hidden} more rejected lines not shown")
    lines.append("")
    return lines


def section_limitations():
    lines = ["9. LIMITATIONS", THIN_LINE]
    number = 1
    for statement in LIMITATIONS:
        lines += wrap_item(f"{number}. ", statement)
        number += 1
    lines += ["", THICK_LINE, " END OF REPORT", THICK_LINE]
    return lines


def build_forensic_report(evidence_path, log_format, hash_before, hash_after,
                          events_table, flagged, rejected, threshold, window_seconds,
                          analysis_time=None):
    """Assemble the full report and return it as one text string.

    hash_after must be calculated AFTER all analysis and exports are finished,
    so it can be compared with hash_before.
    """
    if analysis_time is None:
        analysis_time = datetime.now()
    summary = overall_summary(events_table)

    lines = []
    lines += section_header(analysis_time)
    lines += section_evidence(evidence_path, log_format, analysis_time)
    lines += section_integrity(hash_before, hash_after)
    lines += section_settings(threshold, window_seconds)
    lines += section_summary(summary, rejected)
    lines += section_flagged(flagged)
    lines += section_top_ip_and_usernames(events_table, flagged)
    lines += section_findings(events_table, flagged, threshold, window_seconds)
    lines += section_rejected(rejected)
    lines += section_limitations()
    return "\n".join(lines) + "\n"


def write_report(report_text, output_folder, evidence_path):
    """Save the report as forensic_report.txt. Returns the file path.

    Raises ValueError if the output folder is the evidence folder, and OSError
    if the folder cannot be created or written.
    """
    check_output_is_safe(output_folder, evidence_path)
    folder = ensure_output_folder(output_folder)
    file_path = folder / REPORT_NAME
    with open(file_path, "w", encoding="utf-8") as report_file:
        report_file.write(report_text)
    return file_path


# ===========================================================================
# PART 3: PROFESSIONAL HTML & PDF FORENSIC REPORTS
# ===========================================================================

METHODOLOGY_STEPS = [
    "Evidence was selected or acquired in read-only mode.",
    "A SHA-256 baseline hash was calculated before reading the log content.",
    "Authentication records were parsed line by line according to the selected log format.",
    "Parsed events were converted into a structured table and analyzed.",
    "The configured sliding time-window brute-force detection rule was applied.",
    "Suspicious authentication activity matching the rule was identified and classified by severity.",
    "Statistical summaries and forensic visualisations were generated.",
    "Structured exports and forensic investigation reports were written to the output directory.",
    "A post-analysis SHA-256 hash of the original evidence file was calculated.",
    "The before and after SHA-256 hashes were compared to verify evidence integrity.",
]

CHART_CAPTIONS = [
    ("attempts_timeline.png", "Figure 1. Authentication activity over time."),
    ("top_ips.png", "Figure 2. IP addresses with the highest number of failed logins."),
    ("login_results.png", "Figure 3. Distribution of successful and failed authentication attempts."),
]


def integrity_status_label(hash_before, hash_after):
    """Return the short status code: EVIDENCE UNCHANGED, EVIDENCE CHANGED, or NOT VERIFIED."""
    if hash_after is None or not hash_before:
        return "NOT VERIFIED"
    if hash_before == hash_after:
        return "EVIDENCE UNCHANGED"
    return "EVIDENCE CHANGED"


def build_key_findings_list(events_table, flagged, rejected, hash_before, hash_after,
                            threshold, window_seconds):
    """Return a LIST of factual key-finding strings derived strictly from the analysis."""
    findings = []

    if flagged:
        findings.append(
            f"{plural(len(flagged), 'IP address').replace('addresss', 'addresses')} "
            f"matched the configured brute-force detection rule "
            f"(>= {threshold} failed attempts within {window_seconds} seconds)."
        )
        strongest = max(flagged, key=lambda item: item["burst_failures"])
        findings.append(
            f"The highest observed burst contained {plural(strongest['burst_failures'], 'failed attempt')} "
            f"within {plural(strongest['time_span_seconds'], 'second')} from IP address "
            f"{strongest['ip']} (flagged as {strongest['severity']} severity)."
        )
        post_burst_ips = [item["ip"] for item in flagged if item["success_after_burst"]]
        if post_burst_ips:
            findings.append(
                f"A successful login was recorded after a failed-login burst for IP address "
                f"{', '.join(post_burst_ips)}; the affected account(s) should be reviewed."
            )
    else:
        findings.append(
            f"No IP addresses matched the configured detection rule "
            f"(>= {threshold} failed attempts within {window_seconds} seconds)."
        )

    if not events_table.empty:
        usernames_df = targeted_usernames(events_table)
        if not usernames_df.empty:
            top_user = str(usernames_df.iloc[0]["username"])
            top_user_count = int(usernames_df.iloc[0]["failed_logins"])
            findings.append(
                f"The most frequently targeted username was {top_user} "
                f"({plural(top_user_count, 'failed attempt')})."
            )

        slow_df = find_slow_candidates(per_ip_summary(events_table), flagged, threshold)
        for _idx, row in slow_df.iterrows():
            findings.append(
                f"Observation: IP address {row['ip']} generated "
                f"{plural(int(row['failed_logins']), 'failed attempt')} in total, "
                f"but did not reach {threshold} failures within {window_seconds} seconds."
            )

    if rejected:
        findings.append(
            f"{plural(len(rejected), 'unparseable log line')} could not be parsed and "
            "were excluded from structured analysis."
        )
    else:
        findings.append("All non-blank lines in the evidence file were parsed without exceptions.")

    status = integrity_status_label(hash_before, hash_after)
    if status == "EVIDENCE UNCHANGED":
        findings.append("The evidence SHA-256 hash remained unchanged before and after analysis.")
    elif status == "EVIDENCE CHANGED":
        findings.append("WARNING: The evidence SHA-256 hash differed after analysis (EVIDENCE CHANGED).")
    else:
        findings.append("Post-analysis SHA-256 integrity verification has not been completed (NOT VERIFIED).")

    return findings


def _resolve_chart_map(chart_paths):
    """Map chart filename -> Path for existing PNG chart files."""
    chart_map = {}
    if chart_paths:
        for item in chart_paths:
            path = Path(item)
            if path.exists():
                chart_map[path.name] = path
    return chart_map


def _severity_badge_html(severity):
    """Return subtle inline HTML badge styling for LOW, MEDIUM, HIGH, or CRITICAL."""
    styles = {
        "LOW": "background:#2563EB;color:#E6E4DF;border:1px solid #DCE3EA;",
        "MEDIUM": "background:#33302A;color:#D8D2C5;border:1px solid #DCE3EA;",
        "HIGH": "background:#3A2A23;color:#E6C9BC;border:1px solid #8C5A48;",
        "CRITICAL": "background:#422320;color:#F0C7C2;border:1px solid #9E524B;",
    }
    style = styles.get(severity, "background:#15202B;color:#E6E4DF;border:1px solid #DCE3EA;")
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:4px;'
        f'font-size:11px;font-weight:700;letter-spacing:0.05em;{style}">'
        f"{html.escape(str(severity))}</span>"
    )


def build_html_report(evidence_path, log_format, hash_before, hash_after,
                      events_table, flagged, rejected, threshold, window_seconds,
                      chart_paths=None, analysis_time=None):
    """Build a self-contained, professional HTML forensic report (forensic_report.html)."""
    if analysis_time is None:
        analysis_time = datetime.now()

    path_obj = Path(evidence_path)
    summary = overall_summary(events_table)
    status_code = integrity_status_label(hash_before, hash_after)
    statement = integrity_statement(hash_before, hash_after)
    format_label = LOG_FORMAT_NAMES.get(log_format, str(log_format).upper())
    hash_after_display = hash_after if hash_after is not None else "Not calculated (NOT VERIFIED)"

    if status_code == "EVIDENCE UNCHANGED":
        status_color = "#2563EB"
        status_bg = "#F2F4F0"
        status_border = "#DCE3EA"
    elif status_code == "EVIDENCE CHANGED":
        status_color = "#8C4A42"
        status_bg = "#F9F1F0"
        status_border = "#8C4A42"
    else:
        status_color = "#6E6556"
        status_bg = "#F5F3EF"
        status_border = "#DCE3EA"

    # Section 4: Suspicious Activity table rows
    if flagged:
        flagged_rows_html = []
        for rec in flagged:
            users_str = ", ".join(rec["targeted_usernames"]) or "(none)"
            succ_after = "YES" if rec["success_after_burst"] else "NO"
            flagged_rows_html.append(
                "<tr>"
                f"<td><code>{html.escape(rec['ip'])}</code></td>"
                f"<td>{rec['total_attempts']}</td>"
                f"<td>{rec['failed_attempts']}</td>"
                f"<td>{rec['successful_attempts']}</td>"
                f"<td><strong>{rec['burst_failures']}</strong></td>"
                f"<td>{html.escape(show_time(rec['first_seen']))}</td>"
                f"<td>{html.escape(show_time(rec['last_seen']))}</td>"
                f"<td>{rec['time_span_seconds']}s</td>"
                f"<td>{html.escape(users_str)}</td>"
                f"<td>{succ_after}</td>"
                f"<td>{_severity_badge_html(rec['severity'])}</td>"
                "</tr>"
            )
        suspicious_section_html = (
            "<table><thead><tr>"
            "<th>IP Address</th><th>Total Attempts</th><th>Failed Attempts</th>"
            "<th>Successful Attempts</th><th>Burst Failures</th><th>First Seen</th>"
            "<th>Last Seen</th><th>Time Span</th><th>Targeted Usernames</th>"
            "<th>Success After Burst</th><th>Severity</th>"
            "</tr></thead><tbody>"
            + "".join(flagged_rows_html)
            + "</tbody></table>"
        )
    else:
        suspicious_section_html = (
            '<div class="empty-box">No IP addresses matched the configured detection rule.</div>'
        )

    # Section 5: Key Findings
    findings_items = build_key_findings_list(
        events_table, flagged, rejected, hash_before, hash_after, threshold, window_seconds
    )
    findings_html = "<ul>" + "".join(f"<li>{html.escape(item)}</li>" for item in findings_items) + "</ul>"

    # Section 6: Parser Exceptions
    if rejected:
        rej_rows = []
        for line_no, reason, raw_text in rejected[:MAX_REJECTED_SHOWN]:
            rej_rows.append(
                "<tr>"
                f"<td>{line_no}</td>"
                f"<td>{html.escape(reason)}</td>"
                f"<td><code>{html.escape(raw_text[:120])}</code></td>"
                "</tr>"
            )
        extra_note = ""
        if len(rejected) > MAX_REJECTED_SHOWN:
            extra_note = (
                f"<p class='muted'>... and {len(rejected) - MAX_REJECTED_SHOWN} additional "
                "rejected records omitted for brevity.</p>"
            )
        exceptions_html = (
            "<table><thead><tr><th>Line Number</th><th>Reason</th><th>Original Line</th></tr></thead>"
            f"<tbody>{''.join(rej_rows)}</tbody></table>{extra_note}"
        )
    else:
        exceptions_html = '<div class="empty-box">No rejected records were identified.</div>'

    # Section 7: Analysis Tables
    top_ips_df = top_attacking_ips(events_table, how_many=5) if not events_table.empty else None
    top_users_df = targeted_usernames(events_table).head(5) if not events_table.empty else None
    per_ip_df = per_ip_summary(events_table).head(10) if not events_table.empty else None

    if top_ips_df is not None and not top_ips_df.empty:
        top_ips_html = (
            "<table><thead><tr><th>IP Address</th><th>Failed Logins</th></tr></thead><tbody>"
            + "".join(
                f"<tr><td><code>{html.escape(str(r['ip']))}</code></td><td>{int(r['failed_logins'])}</td></tr>"
                for _, r in top_ips_df.iterrows()
            )
            + "</tbody></table>"
        )
    else:
        top_ips_html = '<div class="empty-box">No failed logins recorded.</div>'

    if top_users_df is not None and not top_users_df.empty:
        top_users_html = (
            "<table><thead><tr><th>Username</th><th>Failed Logins</th></tr></thead><tbody>"
            + "".join(
                f"<tr><td>{html.escape(str(r['username']))}</td><td>{int(r['failed_logins'])}</td></tr>"
                for _, r in top_users_df.iterrows()
            )
            + "</tbody></table>"
        )
    else:
        top_users_html = '<div class="empty-box">No targeted usernames recorded.</div>'

    if per_ip_df is not None and not per_ip_df.empty:
        per_ip_html = (
            "<table><thead><tr><th>IP Address</th><th>Total Attempts</th><th>Failed Logins</th>"
            "<th>Successful Logins</th><th>First Seen</th><th>Last Seen</th><th>Usernames Tried</th>"
            "</tr></thead><tbody>"
            + "".join(
                "<tr>"
                f"<td><code>{html.escape(str(r['ip']))}</code></td>"
                f"<td>{int(r['total_attempts'])}</td>"
                f"<td>{int(r['failed_logins'])}</td>"
                f"<td>{int(r['successful_logins'])}</td>"
                f"<td>{html.escape(show_time(r['first_seen'].to_pydatetime()))}</td>"
                f"<td>{html.escape(show_time(r['last_seen'].to_pydatetime()))}</td>"
                f"<td>{int(r['usernames_tried'])}</td>"
                "</tr>"
                for _, r in per_ip_df.iterrows()
            )
            + "</tbody></table>"
        )
    else:
        per_ip_html = '<div class="empty-box">No valid events available.</div>'

    # Section 8: Visual Analysis (embed PNG charts as base64 data URIs)
    chart_map = _resolve_chart_map(chart_paths)
    charts_html_parts = []
    for filename, caption in CHART_CAPTIONS:
        if filename in chart_map:
            b64_data = base64.b64encode(chart_map[filename].read_bytes()).decode("ascii")
            charts_html_parts.append(
                '<div class="chart-card">'
                f'<img src="data:image/png;base64,{b64_data}" alt="{html.escape(caption)}" />'
                f'<div class="chart-caption">{html.escape(caption)}</div>'
                "</div>"
            )
    if charts_html_parts:
        visuals_html = "".join(charts_html_parts)
    else:
        visuals_html = '<div class="empty-box">Visualisations were not available for embedding.</div>'

    # Section 9: Methodology
    methodology_html = (
        "<ol>" + "".join(f"<li>{html.escape(step)}</li>" for step in METHODOLOGY_STEPS) + "</ol>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>LOGTRAIL — Digital Forensic Investigation Report ({html.escape(path_obj.name)})</title>
<style>
  body {{
    font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, Helvetica, Arial, sans-serif;
    background-color: #F7F5F0;
    color: #15202B;
    margin: 0;
    padding: 32px 20px;
    line-height: 1.55;
  }}
  .report-container {{
    max-width: 980px;
    margin: 0 auto;
    background: #F7F5F0;
    border: 1px solid #DCE3EA;
    border-radius: 6px;
    overflow: hidden;
  }}
  .cover-banner {{
    background-color: #15202B;
    color: #F7F5F0;
    padding: 30px 36px;
    border-bottom: 4px solid #DCE3EA;
  }}
  .cover-brand {{
    font-size: 13px;
    letter-spacing: 0.14em;
    color: #DCE3EA;
    font-weight: 700;
    text-transform: uppercase;
  }}
  .cover-title {{
    font: 500 28px/1.15 Georgia, "Times New Roman", serif;
    margin: 6px 0 4px 0;
    letter-spacing: -0.025em;
  }}
  .cover-subtitle {{
    font-size: 15px;
    color: #C2BDB2;
    margin-bottom: 20px;
  }}
  .cover-meta {{
    display: flex;
    flex-wrap: wrap;
    gap: 24px;
    padding-top: 16px;
    border-top: 1px solid #DCE3EA;
    font-size: 13px;
    color: #F7F5F0;
  }}
  .cover-meta span {{
    color: #DCE3EA;
    text-transform: uppercase;
    font-size: 11px;
    letter-spacing: 0.06em;
    display: block;
  }}
  .content {{
    padding: 28px 36px 36px 36px;
  }}
  .forensic-notice {{
    background: #FFFFFF;
    border-left: 4px solid #2563EB;
    padding: 12px 16px;
    font-size: 13px;
    color: #15202B;
    margin-bottom: 24px;
    border-radius: 0 4px 4px 0;
  }}
  h2 {{
    font-size: 15px;
    color: #15202B;
    border-bottom: 2px solid #DCE3EA;
    padding-bottom: 6px;
    margin-top: 30px;
    margin-bottom: 14px;
  }}
  h3 {{
    font-size: 13.5px;
    color: #2563EB;
    margin-top: 18px;
    margin-bottom: 8px;
  }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }}
  .kpi-box {{
    background: #FFFFFF;
    border: 1px solid #DCE3EA;
    border-radius: 12px;
    padding: 12px 14px;
  }}
  .kpi-label {{
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: #DCE3EA;
    font-weight: 600;
  }}
  .kpi-val {{
    font-size: 20px;
    font-weight: 700;
    color: #15202B;
    margin-top: 2px;
  }}
  .integrity-box {{
    background: {status_bg};
    border: 1px solid {status_border};
    border-radius: 6px;
    padding: 16px 18px;
    margin-bottom: 16px;
  }}
  .hash-line {{
    font-family: Consolas, "Courier New", monospace;
    font-size: 12.5px;
    background: #15202B;
    color: #F7F5F0;
    padding: 8px 12px;
    border-radius: 4px;
    word-break: break-all;
    margin: 4px 0 10px 0;
  }}
  .status-pill {{
    display: inline-block;
    font-weight: 700;
    color: {status_color};
    font-size: 14px;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
    margin-bottom: 16px;
  }}
  th {{
    background: #2563EB;
    color: #F7F5F0;
    text-align: left;
    padding: 8px 10px;
    font-size: 12px;
  }}
  td {{
    padding: 8px 10px;
    border-bottom: 1px solid #C8C0B0;
    vertical-align: top;
  }}
  tr:nth-child(even) td {{
    background: #F1F5F9;
  }}
  code {{
    font-family: Consolas, "Courier New", monospace;
    font-size: 12px;
    background: #F1F5F9;
    padding: 2px 5px;
    border-radius: 3px;
  }}
  .two-col {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 20px;
  }}
  .chart-card {{
    border: 1px solid #DCE3EA;
    border-radius: 6px;
    padding: 14px;
    margin-bottom: 18px;
    background: #F7F5F0;
    text-align: center;
  }}
  .chart-card img {{
    max-width: 100%;
    height: auto;
    border-radius: 4px;
  }}
  .chart-caption {{
    font-size: 12.5px;
    font-weight: 600;
    color: #15202B;
    margin-top: 8px;
  }}
  .empty-box {{
    background: #F1F5F9;
    border: 1px dashed #DCE3EA;
    border-radius: 6px;
    padding: 14px;
    color: #DCE3EA;
    font-size: 13px;
  }}
  .muted {{
    color: #DCE3EA;
    font-size: 12px;
  }}
</style>
</head>
<body>
<div class="report-container">
  <div class="cover-banner">
    <div class="cover-brand">LOGTRAIL</div>
    <div class="cover-title">DIGITAL FORENSIC INVESTIGATION REPORT</div>
    <div class="cover-subtitle">Authentication Log Analysis &amp; Brute-Force Detection</div>
    <div class="cover-meta">
      <div><span>Evidence</span><strong>{html.escape(path_obj.name)}</strong></div>
      <div><span>Log Format</span><strong>{html.escape(str(log_format).upper())}</strong></div>
      <div><span>Analysis Date/Time</span><strong>{html.escape(show_time(analysis_time))}</strong></div>
      <div><span>Integrity Status</span><strong>{html.escape(status_code)}</strong></div>
    </div>
  </div>

  <div class="content">
    <div class="forensic-notice">
      <strong>Forensic Notice:</strong> This report documents <strong>detected suspicious activity</strong>
      matching a configured brute-force detection rule. It is a detection aid and does not constitute proof
      of malicious intent or attacker identity.
    </div>

    <h2>Section 1 — Investigation Summary</h2>
    <table>
      <tbody>
        <tr><td style="width:220px;"><strong>Evidence Filename</strong></td><td><code>{html.escape(path_obj.name)}</code></td></tr>
        <tr><td><strong>Evidence Path</strong></td><td><code>{html.escape(str(path_obj.resolve()))}</code></td></tr>
        <tr><td><strong>Log Format</strong></td><td>{html.escape(format_label)} (<code>{html.escape(str(log_format).upper())}</code>)</td></tr>
        <tr><td><strong>Analysis Timestamp</strong></td><td>{html.escape(show_time(analysis_time))}</td></tr>
        <tr><td><strong>Detection Threshold</strong></td><td>{threshold} failed attempts</td></tr>
        <tr><td><strong>Detection Time Window</strong></td><td>{window_seconds} seconds</td></tr>
      </tbody>
    </table>

    <h2>Section 2 — Evidence Integrity</h2>
    <div class="integrity-box">
      <div><strong>SHA-256 BEFORE ANALYSIS</strong></div>
      <div class="hash-line">{html.escape(str(hash_before))}</div>
      <div><strong>SHA-256 AFTER ANALYSIS</strong></div>
      <div class="hash-line">{html.escape(str(hash_after_display))}</div>
      <div><strong>INTEGRITY STATUS:</strong> <span class="status-pill">{html.escape(status_code)}</span></div>
      <div style="font-size:13px;margin-top:4px;color:#334155;">{html.escape(statement)}</div>
    </div>

    <h2>Section 3 — Executive Summary</h2>
    <div class="kpi-grid">
      <div class="kpi-box"><div class="kpi-label">Total Attempts</div><div class="kpi-val">{summary['total_attempts']}</div></div>
      <div class="kpi-box"><div class="kpi-label">Successful Logins</div><div class="kpi-val">{summary['successful_logins']}</div></div>
      <div class="kpi-box"><div class="kpi-label">Failed Logins</div><div class="kpi-val">{summary['failed_logins']}</div></div>
      <div class="kpi-box"><div class="kpi-label">Failure Rate</div><div class="kpi-val">{summary['failure_rate_percent']}%</div></div>
      <div class="kpi-box"><div class="kpi-label">Unique IPs</div><div class="kpi-val">{summary['unique_ips']}</div></div>
      <div class="kpi-box"><div class="kpi-label">Unique Usernames</div><div class="kpi-val">{summary['unique_usernames']}</div></div>
      <div class="kpi-box"><div class="kpi-label">Missing Usernames</div><div class="kpi-val">{summary['events_missing_username']}</div></div>
      <div class="kpi-box"><div class="kpi-label">First Event</div><div class="kpi-val" style="font-size:13px;">{html.escape(show_time(summary['first_event']))}</div></div>
      <div class="kpi-box"><div class="kpi-label">Last Event</div><div class="kpi-val" style="font-size:13px;">{html.escape(show_time(summary['last_event']))}</div></div>
    </div>

    <h2>Section 4 — Suspicious Activity</h2>
    <p class="muted">IP addresses matching the configured detection rule (&gt;= {threshold} failed authentication attempts within {window_seconds} seconds).</p>
    {suspicious_section_html}

    <h2>Section 5 — Key Findings</h2>
    {findings_html}

    <h2>Section 6 — Parser Exceptions</h2>
    <p class="muted">Records that could not be parsed and were excluded from structured analysis.</p>
    {exceptions_html}

    <h2>Section 7 — Analysis Tables</h2>
    <div class="two-col">
      <div>
        <h3>Top IPs by Failed Logins</h3>
        {top_ips_html}
      </div>
      <div>
        <h3>Targeted Usernames</h3>
        {top_users_html}
      </div>
    </div>
    <h3>Per-IP Activity Summary</h3>
    {per_ip_html}

    <h2>Section 8 — Visual Analysis</h2>
    {visuals_html}

    <h2>Section 9 — Methodology</h2>
    {methodology_html}

    <h2>Section 10 — Final Integrity Verification</h2>
    <div class="integrity-box">
      <div style="font-weight:700;font-size:14px;margin-bottom:8px;">FINAL EVIDENCE STATUS</div>
      <div><strong>SHA-256 BEFORE:</strong></div>
      <div class="hash-line">{html.escape(str(hash_before))}</div>
      <div><strong>SHA-256 AFTER:</strong></div>
      <div class="hash-line">{html.escape(str(hash_after_display))}</div>
      <div><strong>RESULT:</strong> <span class="status-pill">{html.escape(status_code)}</span></div>
    </div>
  </div>
</div>
</body>
</html>
"""


def write_html_report(html_text, output_folder, evidence_path):
    """Save the HTML report as forensic_report.html. Returns the file path."""
    check_output_is_safe(output_folder, evidence_path)
    folder = ensure_output_folder(output_folder)
    file_path = folder / HTML_REPORT_NAME
    with open(file_path, "w", encoding="utf-8") as html_file:
        html_file.write(html_text)
    return file_path


def write_pdf_report(evidence_path, log_format, hash_before, hash_after,
                     events_table, flagged, rejected, threshold, window_seconds,
                     output_folder, chart_paths=None, analysis_time=None):
    """Generate a multi-page PDF forensic report (forensic_report.pdf) using matplotlib PdfPages."""
    import matplotlib.image as mpimg
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_pdf import PdfPages

    check_output_is_safe(output_folder, evidence_path)
    folder = ensure_output_folder(output_folder)
    pdf_path = folder / PDF_REPORT_NAME

    if analysis_time is None:
        analysis_time = datetime.now()

    path_obj = Path(evidence_path)
    summary = overall_summary(events_table)
    status_code = integrity_status_label(hash_before, hash_after)
    statement = integrity_statement(hash_before, hash_after)
    hash_after_display = hash_after if hash_after is not None else "Not calculated (NOT VERIFIED)"
    findings = build_key_findings_list(
        events_table, flagged, rejected, hash_before, hash_after, threshold, window_seconds
    )

    # Build Page 1 text: Cover + Sections 1 to 5
    p1_lines = [
        "LOGTRAIL — DIGITAL FORENSIC INVESTIGATION REPORT",
        "Authentication Log Analysis & Brute-Force Detection",
        "=" * 78,
        f"Evidence: {path_obj.name}   |   Log Format: {str(log_format).upper()}   |   Analysis Time: {show_time(analysis_time)}",
        "",
        "SECTION 1 — INVESTIGATION SUMMARY",
        "-" * 78,
        f"Evidence Filename      : {path_obj.name}",
        f"Evidence Path          : {path_obj.resolve()}",
        f"Log Format             : {LOG_FORMAT_NAMES.get(log_format, log_format)}",
        f"Analysis Timestamp     : {show_time(analysis_time)}",
        f"Detection Threshold    : {threshold} failed attempts",
        f"Detection Time Window  : {window_seconds} seconds",
        "",
        "SECTION 2 — EVIDENCE INTEGRITY",
        "-" * 78,
        f"SHA-256 BEFORE ANALYSIS: {hash_before}",
        f"SHA-256 AFTER ANALYSIS : {hash_after_display}",
        f"INTEGRITY STATUS       : {status_code}",
        f"Detail                 : {statement}",
        "",
        "SECTION 3 — EXECUTIVE SUMMARY",
        "-" * 78,
        f"Total Attempts   : {summary['total_attempts']:<8} Successful Logins : {summary['successful_logins']:<8} Failed Logins : {summary['failed_logins']} ({summary['failure_rate_percent']}%)",
        f"Unique IPs       : {summary['unique_ips']:<8} Unique Usernames  : {summary['unique_usernames']:<8} Missing Users : {summary['events_missing_username']}",
        f"First Event      : {show_time(summary['first_event'])}   |   Last Event : {show_time(summary['last_event'])}",
        "",
        "SECTION 4 — SUSPICIOUS ACTIVITY (Detection Rule Matched)",
        "-" * 78,
    ]
    if flagged:
        p1_lines.append(
            f"{'IP Address':<16} {'Tot':>4} {'Fail':>4} {'Succ':>4} {'Burst':>5} {'Span':>5} {'After':>5} {'Severity':<9} Targeted Usernames"
        )
        for rec in flagged:
            users_str = ", ".join(rec["targeted_usernames"]) or "(none)"
            after_str = "YES" if rec["success_after_burst"] else "NO"
            p1_lines.append(
                f"{rec['ip']:<16} {rec['total_attempts']:>4} {rec['failed_attempts']:>4} "
                f"{rec['successful_attempts']:>4} {rec['burst_failures']:>5} "
                f"{str(rec['time_span_seconds']) + 's':>5} {after_str:>5} "
                f"{rec['severity']:<9} {users_str[:28]}"
            )
    else:
        p1_lines.append("No IP addresses matched the configured detection rule.")

    p1_lines += ["", "SECTION 5 — KEY FINDINGS", "-" * 78]
    for item in findings:
        p1_lines += textwrap.wrap(item, width=76, initial_indent="• ", subsequent_indent="  ")

    # Build Page 2 text: Sections 6, 7, 9, 10
    p2_lines = [
        "LOGTRAIL — FORENSIC REPORT (CONTINUED)",
        "=" * 78,
        "SECTION 6 — PARSER EXCEPTIONS",
        "-" * 78,
    ]
    if rejected:
        for line_no, reason, raw_text in rejected[:10]:
            p2_lines.append(f"Line {line_no:<4}: {reason} -> {raw_text[:45]!r}")
        if len(rejected) > 10:
            p2_lines.append(f"... and {len(rejected) - 10} more rejected records.")
    else:
        p2_lines.append("No rejected records were identified.")

    p2_lines += ["", "SECTION 7 — ANALYSIS TABLES", "-" * 78]
    if not events_table.empty:
        top_ips_df = top_attacking_ips(events_table, how_many=5)
        p2_lines.append("Top IPs by Failed Logins:")
        if top_ips_df.empty:
            p2_lines.append("  (none)")
        else:
            for _, r in top_ips_df.iterrows():
                p2_lines.append(f"  {r['ip']:<18} {int(r['failed_logins'])} failed logins")

        p2_lines.append("Targeted Usernames:")
        top_users_df = targeted_usernames(events_table).head(5)
        if top_users_df.empty:
            p2_lines.append("  (none)")
        else:
            for _, r in top_users_df.iterrows():
                p2_lines.append(f"  {str(r['username']):<18} {int(r['failed_logins'])} failed logins")

        p2_lines.append("Per-IP Summary:")
        for _, r in per_ip_summary(events_table).head(7).iterrows():
            p2_lines.append(
                f"  {r['ip']:<16} total={int(r['total_attempts'])} "
                f"failed={int(r['failed_logins'])} success={int(r['successful_logins'])} "
                f"users={int(r['usernames_tried'])}"
            )
    else:
        p2_lines.append("No valid events available for analysis tables.")

    p2_lines += ["", "SECTION 9 — METHODOLOGY", "-" * 78]
    for idx, step in enumerate(METHODOLOGY_STEPS, start=1):
        p2_lines.append(f"{idx:>2}. {step}")

    p2_lines += [
        "",
        "SECTION 10 — FINAL INTEGRITY VERIFICATION",
        "-" * 78,
        "FINAL EVIDENCE STATUS",
        f"SHA-256 BEFORE : {hash_before}",
        f"SHA-256 AFTER  : {hash_after_display}",
        f"RESULT         : {status_code}",
    ]

    with PdfPages(pdf_path) as pdf:
        # Render text pages
        for page_lines in (p1_lines, p2_lines):
            fig = plt.figure(figsize=(8.27, 11.69))  # A4 portrait
            fig.patch.set_facecolor("white")
            fig.text(
                0.06,
                0.95,
                "\n".join(page_lines),
                va="top",
                ha="left",
                family="monospace",
                fontsize=8.2,
                color="#0f172a",
                linespacing=1.35,
            )
            pdf.savefig(fig)
            plt.close(fig)

        # Page 3: Section 8 — Visual Analysis (embed existing PNG charts if available)
        chart_map = _resolve_chart_map(chart_paths)
        available_charts = [
            (chart_map[name], caption)
            for name, caption in CHART_CAPTIONS
            if name in chart_map
        ]
        if available_charts:
            fig, axes = plt.subplots(len(available_charts), 1, figsize=(8.27, 11.69))
            fig.patch.set_facecolor("white")
            fig.suptitle(
                "SECTION 8 — VISUAL ANALYSIS",
                fontsize=12,
                fontweight="bold",
                y=0.97,
            )
            if len(available_charts) == 1:
                axes = [axes]
            for ax, (img_path, caption) in zip(axes, available_charts):
                img = mpimg.imread(str(img_path))
                ax.imshow(img)
                ax.set_title(caption, fontsize=9.5, pad=6)
                ax.axis("off")
            fig.tight_layout(rect=[0.03, 0.03, 0.97, 0.94])
            pdf.savefig(fig)
            plt.close(fig)

    return pdf_path


# ---------------------------------------------------------------------------
# Quick manual demo of the WHOLE forensic workflow:
#   python report.py data\auth_mixed.log ssh [output_folder]
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    from analysis import events_to_dataframe
    from detector import DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS, detect_bruteforce
    from integrity import calculate_sha256
    from log_parser import parse_log_file

    path = "data/auth_mixed.log"
    chosen_format = "ssh"
    folder = "output"
    if len(sys.argv) > 1:
        path = sys.argv[1]
    if len(sys.argv) > 2:
        chosen_format = sys.argv[2]
    if len(sys.argv) > 3:
        folder = sys.argv[3]

    hash_before = calculate_sha256(path)                              # 1. hash BEFORE
    parsed_events, rejected_lines = parse_log_file(path, chosen_format)   # 2. read + parse
    flagged_ips = detect_bruteforce(parsed_events)                    # 3. analyse
    events_table = events_to_dataframe(parsed_events)
    export_all(events_table, flagged_ips, folder, path, hash_before,  # 4. outputs
               DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS)
    hash_after = calculate_sha256(path)                               # 5. hash AFTER

    report_text = build_forensic_report(                              # 6. report
        path, chosen_format, hash_before, hash_after, events_table, flagged_ips,
        rejected_lines, DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS)
    print(f"Saved: {write_report(report_text, folder, path)}")
