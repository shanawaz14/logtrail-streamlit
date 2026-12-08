"""log_parser.py - Turns raw log lines into structured events.

The parser reads evidence ONE LINE AT A TIME. For every line it either:
  * produces an EVENT (a dictionary), or
  * records the line as REJECTED (a tuple) and carries on.
It never crashes because of a bad line.

Two log formats are supported (chosen with the log_format parameter):
  "ssh" : 2026-03-15 11:15:20 sshd Failed password for admin from 192.168.1.50
  "web" : 192.168.1.10 - alice [2026-03-16 08:05:12] "POST /login HTTP/1.1" 302 512
"""

import ipaddress
import re
from datetime import datetime

# ---------------------------------------------------------------------------
# Constants (values that never change while the program runs)
# ---------------------------------------------------------------------------

# The two possible login results. Using constants avoids typing mistakes
# such as "Failed" vs "FAILED" in different files.
SUCCESS = "SUCCESS"
FAILED = "FAILED"

# The only timestamp layout we accept: year-month-day hour:minute:second
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"

# A regular expression is a pattern that describes the shape of a string.
# Each (...) is a "capture group" - the piece of the line we want to extract.
#   \d{4} = exactly 4 digits     \S+ = one or more non-space characters
SSH_PATTERN = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) sshd "
    r"(Accepted|Failed) password for (\S+) from (\S+)$"
)
WEB_PATTERN = re.compile(
    r'^(\S+) - (\S+) \[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] '
    r'"[A-Z]+ \S+ HTTP/[\d.]+" (\d{3}) \d+$'
)

# SETS of web status codes. A set is ideal here because we only ever ask
# "is this code in the group?" - order and duplicates do not matter.
WEB_SUCCESS_CODES = {"200", "302"}
WEB_FAILURE_CODES = {"401", "403"}


# ---------------------------------------------------------------------------
# Small helper functions
# ---------------------------------------------------------------------------

def parse_timestamp(text):
    """Convert text like '2026-03-15 11:15:20' into a datetime object.

    Raises ValueError with a clear message if the date/time is impossible
    (for example month 13, or 30 February).
    """
    try:
        return datetime.strptime(text, TIMESTAMP_FORMAT)
    except ValueError:
        raise ValueError(f"Invalid timestamp: '{text}'")


def validate_ip(text):
    """Return the IP address text if it is a real IP, otherwise raise ValueError."""
    try:
        ipaddress.ip_address(text)  # rejects things like 999.999.1.1
    except ValueError:
        raise ValueError(f"Invalid IP address: '{text}'")
    return text


# ---------------------------------------------------------------------------
# One function per log format. Each takes ONE line and returns ONE event
# dictionary, or raises ValueError explaining why the line was rejected.
# ---------------------------------------------------------------------------

def parse_ssh_line(line):
    """Parse one SSH authentication line into an event dictionary."""
    match = SSH_PATTERN.match(line)
    if match is None:
        raise ValueError("Malformed line: does not match the SSH log format")

    # .groups() returns the 4 captured pieces, in order, as a tuple.
    timestamp_text, outcome, username, ip_text = match.groups()

    if outcome == "Accepted":
        result = SUCCESS
    else:
        result = FAILED

    return {
        "timestamp": parse_timestamp(timestamp_text),
        "username": username,
        "ip": validate_ip(ip_text),
        "result": result,
    }


def parse_web_line(line):
    """Parse one web-server login line into an event dictionary."""
    match = WEB_PATTERN.match(line)
    if match is None:
        raise ValueError("Malformed line: does not match the web log format")

    ip_text, username, timestamp_text, status_code = match.groups()

    if status_code in WEB_SUCCESS_CODES:
        result = SUCCESS
    elif status_code in WEB_FAILURE_CODES:
        result = FAILED
    else:
        raise ValueError(f"Malformed line: unrecognised status code {status_code}")

    # In web logs a username of "-" means "no username supplied".
    # We store None (Python's "nothing") - pandas will treat it as missing data.
    if username == "-":
        username = None

    return {
        "timestamp": parse_timestamp(timestamp_text),
        "username": username,
        "ip": validate_ip(ip_text),
        "result": result,
    }


# DICTIONARY that maps a format name to the function that parses it.
# This is the "switch" between log formats: adding a new format later
# only needs one new function and one new entry here.
LINE_PARSERS = {
    "ssh": parse_ssh_line,
    "web": parse_web_line,
}


# ---------------------------------------------------------------------------
# The main function: read a whole evidence file
# ---------------------------------------------------------------------------

def parse_log_file(file_path, log_format="ssh"):
    """Read an evidence file line by line.

    Returns a tuple: (events, rejected)
      events   : LIST of event dictionaries
                 {"line_number", "timestamp", "username", "ip", "result"}
      rejected : LIST of tuples (line_number, reason, original_line_text)

    Raises:
      ValueError        - unknown log format, or the file contains no lines
      FileNotFoundError - the evidence file does not exist
    """
    if log_format not in LINE_PARSERS:
        choices = ", ".join(LINE_PARSERS)
        raise ValueError(f"Unknown log format '{log_format}'. Choose from: {choices}")
    parse_line = LINE_PARSERS[log_format]  # pick the right function from the dictionary

    events = []
    rejected = []
    non_blank_lines = 0

    # "r" = READ-ONLY. We never open evidence in a mode that could change it.
    # errors="replace" stops odd bytes in a damaged file from crashing us.
    with open(file_path, "r", encoding="utf-8", errors="replace") as evidence_file:
        # enumerate(..., start=1) gives us line numbers 1, 2, 3...
        for line_number, raw_line in enumerate(evidence_file, start=1):
            line = raw_line.strip()
            if line == "":
                continue  # ignore blank lines
            non_blank_lines += 1

            try:
                event = parse_line(line)
                event["line_number"] = line_number  # remember where it came from
                events.append(event)
            except ValueError as error:
                # Bad line: record WHY and WHERE, then continue with the next line.
                rejected.append((line_number, str(error), line))

    if non_blank_lines == 0:
        raise ValueError("Evidence file is empty")

    return events, rejected


# ---------------------------------------------------------------------------
# Quick manual test:  python log_parser.py data\auth_mixed.log ssh
# (this block only runs when the file is run directly, not when imported)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys

    path = "data/auth_mixed.log"
    chosen_format = "ssh"
    if len(sys.argv) > 1:
        path = sys.argv[1]
    if len(sys.argv) > 2:
        chosen_format = sys.argv[2]

    parsed_events, rejected_lines = parse_log_file(path, chosen_format)

    success_count = 0
    failed_count = 0
    for parsed_event in parsed_events:
        if parsed_event["result"] == SUCCESS:
            success_count += 1
        else:
            failed_count += 1

    print(f"File: {path}   Format: {chosen_format}")
    print(f"Valid events: {len(parsed_events)} "
          f"(successful: {success_count}, failed: {failed_count})")
    print(f"Rejected lines: {len(rejected_lines)}")
    for line_number, reason, text in rejected_lines:
        print(f"  line {line_number}: {reason}  ->  {text}")
