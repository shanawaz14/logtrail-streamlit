"""analysis.py - pandas analysis of the parsed authentication events.

The parser gives us a LIST of event dictionaries. Here we turn that list into
a pandas DataFrame (a table: one row per event, one column per field) so we can
use pandas tools - groupby, sorting, filtering, aggregation - to answer
investigative questions such as "which IP failed the most?".

None of these functions change the evidence or the original list of events.
"""

import pandas as pd

from log_parser import FAILED, SUCCESS, validate_ip

# The columns of the events table, in a fixed order.
COLUMNS = ["line_number", "timestamp", "username", "ip", "result"]

# Text shown in place of a missing username (for example web log "-").
NO_USERNAME_LABEL = "(no username)"


# ---------------------------------------------------------------------------
# 1. From a list of events to a DataFrame
# ---------------------------------------------------------------------------

def events_to_dataframe(events):
    """Convert the parser's list of event dictionaries into a DataFrame.

    Rows are sorted by time. A missing username (None) becomes NaN, which is
    how pandas represents missing data.
    """
    df = pd.DataFrame(events, columns=COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])       # real datetime column
    # kind="stable" keeps the original line order for events with equal times.
    df = df.sort_values("timestamp", kind="stable").reset_index(drop=True)
    return df


# ---------------------------------------------------------------------------
# 2. Headline statistics
# ---------------------------------------------------------------------------

def overall_summary(df):
    """Return a dictionary of headline numbers for the whole evidence file."""
    total = len(df)
    failed = int((df["result"] == FAILED).sum())          # True counts as 1
    successful = int((df["result"] == SUCCESS).sum())

    if total > 0:
        failure_rate = round(100 * failed / total, 1)
        first_event = df["timestamp"].min().to_pydatetime()
        last_event = df["timestamp"].max().to_pydatetime()
    else:                                  # no events: avoid dividing by zero
        failure_rate = 0.0
        first_event = None
        last_event = None

    return {
        "total_attempts": total,
        "successful_logins": successful,
        "failed_logins": failed,
        "failure_rate_percent": failure_rate,
        "unique_ips": len(set(df["ip"])),               # a SET removes duplicates
        "unique_usernames": int(df["username"].nunique()),   # nunique skips missing
        "events_missing_username": int(df["username"].isna().sum()),
        "first_event": first_event,
        "last_event": last_event,
    }


# ---------------------------------------------------------------------------
# 3. Per-IP analysis (groupby)
# ---------------------------------------------------------------------------

def failed_logins_per_ip(df):
    """Failed logins for each IP, most failures first."""
    failed = df[df["result"] == FAILED]                    # FILTER rows
    counts = failed.groupby("ip").size()                   # GROUP then COUNT
    counts = counts.sort_values(ascending=False, kind="stable")
    return counts.rename("failed_logins").reset_index()


def successful_logins_per_ip(df):
    """Successful logins for each IP, most successes first."""
    successful = df[df["result"] == SUCCESS]
    counts = successful.groupby("ip").size()
    counts = counts.sort_values(ascending=False, kind="stable")
    return counts.rename("successful_logins").reset_index()


def top_attacking_ips(df, how_many=5):
    """The IPs with the most failed logins (the first `how_many` rows)."""
    return failed_logins_per_ip(df).head(how_many)


def per_ip_summary(df):
    """One row per IP: totals, first/last seen and number of usernames tried."""
    # assign() returns a COPY of the table with two extra True/False columns.
    # Summing True/False values counts them, which makes aggregation easy.
    work = df.assign(
        is_failed=df["result"] == FAILED,
        is_success=df["result"] == SUCCESS,
    )
    summary = work.groupby("ip").agg(          # AGGREGATION: several statistics at once
        total_attempts=("result", "size"),
        failed_logins=("is_failed", "sum"),
        successful_logins=("is_success", "sum"),
        first_seen=("timestamp", "min"),
        last_seen=("timestamp", "max"),
        usernames_tried=("username", "nunique"),
    )
    summary = summary.sort_values(["failed_logins", "total_attempts"], ascending=False)
    return summary.reset_index()


# ---------------------------------------------------------------------------
# 4. Usernames and missing data
# ---------------------------------------------------------------------------

def targeted_usernames(df):
    """Failed logins per username, most targeted first.

    MISSING DATA: events with no username would silently disappear from a
    groupby (pandas skips NaN keys). fillna() replaces them with a visible
    label so the investigator can see that they exist.
    """
    failed = df[df["result"] == FAILED]
    failed = failed.assign(username=failed["username"].fillna(NO_USERNAME_LABEL))
    counts = failed.groupby("username").size()
    counts = counts.sort_values(ascending=False, kind="stable")
    return counts.rename("failed_logins").reset_index()


# ---------------------------------------------------------------------------
# 5. Activity over time
# ---------------------------------------------------------------------------

def activity_over_time(df, freq="h"):
    """Successful and failed logins per time period (default: per hour).

    freq is a pandas time step: "h" = hour, "10min" = ten minutes, "min" = minute.
    Periods with no activity are filled with 0 so charts show quiet times
    honestly instead of skipping them.
    """
    if df.empty:
        return pd.DataFrame(columns=[SUCCESS, FAILED])

    # floor() rounds each timestamp DOWN to the start of its period:
    # 11:15:20 with freq "h" becomes 11:00:00.
    period = df["timestamp"].dt.floor(freq).rename("period")

    # Count rows per (period, result), then unstack() turns the two result
    # values into two columns: SUCCESS and FAILED.
    counts = df.groupby([period, "result"]).size().unstack(fill_value=0)
    counts = counts.reindex(columns=[SUCCESS, FAILED], fill_value=0)

    # Add the quiet periods (rows of zeros) between the first and last activity.
    every_period = pd.date_range(start=period.min(), end=period.max(), freq=freq)
    counts = counts.reindex(every_period, fill_value=0)
    counts.index.name = "period"
    counts.columns.name = None
    return counts


def suspicious_activity_over_time(df, flagged, freq="h"):
    """Failed logins per period that came from FLAGGED IPs only.

    `flagged` is the list of records returned by detector.detect_bruteforce().
    The result covers the same periods as activity_over_time().
    """
    if df.empty:
        return pd.Series(dtype=int, name="suspicious_failed_logins")

    flagged_ips = {record["ip"] for record in flagged}     # SET of flagged IPs
    suspicious = df[(df["result"] == FAILED) & (df["ip"].isin(flagged_ips))]

    period = suspicious["timestamp"].dt.floor(freq).rename("period")
    counts = suspicious.groupby(period).size()

    all_periods = df["timestamp"].dt.floor(freq)
    every_period = pd.date_range(start=all_periods.min(), end=all_periods.max(), freq=freq)
    counts = counts.reindex(every_period, fill_value=0)
    counts.index.name = "period"
    return counts.rename("suspicious_failed_logins")


# ---------------------------------------------------------------------------
# 6. Searching
# ---------------------------------------------------------------------------

def search_by_ip(df, ip):
    """Return every event from one IP address, oldest first.

    Raises ValueError if the text is not a valid IP address (for example 'abc').
    Returns an empty table if the IP is valid but not present in the evidence.
    """
    ip = ip.strip()
    validate_ip(ip)                          # reuses the parser's IP check
    matches = df[df["ip"] == ip]             # FILTER: rows where ip equals the search
    return matches.sort_values("timestamp", kind="stable").reset_index(drop=True)


def search_by_username(df, username):
    """Return every event for one username (case-insensitive), oldest first.

    Raises ValueError if the username is empty.
    """
    username = username.strip()
    if username == "":
        raise ValueError("Username cannot be empty")
    # .str.lower() makes both sides lower case. Missing usernames (NaN) never match.
    matches = df[df["username"].str.lower() == username.lower()]
    return matches.sort_values("timestamp", kind="stable").reset_index(drop=True)


# ---------------------------------------------------------------------------
# Quick manual demo:  python analysis.py data\auth_mixed.log ssh
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    from detector import detect_bruteforce
    from log_parser import parse_log_file

    path = "data/auth_mixed.log"
    chosen_format = "ssh"
    if len(sys.argv) > 1:
        path = sys.argv[1]
    if len(sys.argv) > 2:
        chosen_format = sys.argv[2]

    pd.set_option("display.width", 160)
    pd.set_option("display.max_columns", 20)

    parsed_events, _rejected = parse_log_file(path, chosen_format)
    events_table = events_to_dataframe(parsed_events)
    flagged_ips = detect_bruteforce(parsed_events)

    print(f"=== Evidence: {path} ===")
    print("\n--- Overall summary ---")
    for name, value in overall_summary(events_table).items():
        print(f"{name}: {value}")

    print("\n--- Top attacking IPs (failed logins) ---")
    print(top_attacking_ips(events_table))

    print("\n--- Successful logins per IP ---")
    print(successful_logins_per_ip(events_table))

    print("\n--- Per-IP summary ---")
    print(per_ip_summary(events_table))

    print("\n--- Targeted usernames (failed logins) ---")
    print(targeted_usernames(events_table))

    print("\n--- Failed vs successful logins per hour ---")
    print(activity_over_time(events_table))

    print("\n--- Suspicious (flagged-IP) failed logins per hour ---")
    print(suspicious_activity_over_time(events_table, flagged_ips))
