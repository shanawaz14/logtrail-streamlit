"""detector.py - Brute-force detection using a configurable time window.

THE RULE
    An IP address is FLAGGED when it produces `threshold` or more FAILED
    logins within any `window_seconds`-long stretch of time.

    Example: threshold = 5, window = 60  ->  5 failures within 60 seconds.

    Failures spread thinly over hours do NOT trigger the rule. That is the
    whole point of the time window.

This module is a detection AID. A flagged IP is "suspicious according to the
configured rule", not proof of malicious intent.
"""

from log_parser import FAILED, SUCCESS

# Default settings (the user can change these from the menu later).
DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW_SECONDS = 60

# DICTIONARY giving each severity a number, so we can sort LOW < ... < CRITICAL.
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


# ---------------------------------------------------------------------------
# Step 1: group events by IP address
# ---------------------------------------------------------------------------

def get_timestamp(event):
    """Return the timestamp of an event. Used as a sorting key."""
    return event["timestamp"]


def group_events_by_ip(events):
    """Build a DICTIONARY that maps each IP address to a LIST of its events.

    Example result:
        {"192.168.1.50": [event, event, ...], "192.168.1.10": [event, ...]}
    """
    events_by_ip = {}
    for event in events:
        ip = event["ip"]
        if ip not in events_by_ip:
            events_by_ip[ip] = []        # first time we see this IP
        events_by_ip[ip].append(event)
    return events_by_ip


# ---------------------------------------------------------------------------
# Step 2: the sliding time window
# ---------------------------------------------------------------------------

def seconds_between(earlier_event, later_event):
    """How many seconds passed between two events?"""
    difference = later_event["timestamp"] - earlier_event["timestamp"]  # a timedelta
    return difference.total_seconds()


def find_strongest_burst(failed_events, window_seconds):
    """Find the group of failures packed most tightly inside the time window.

    `failed_events` must be a list of FAILED events from ONE IP, sorted by time.
    Returns a list of the events in the strongest burst (empty if no failures).

    HOW THE SLIDING WINDOW WORKS
    Imagine two markers on the sorted list: `left` and `right`.
      * `right` moves forward one failure at a time (the for loop).
      * If the failures between `left` and `right` span MORE than
        window_seconds, `left` moves forward (the while loop) until the
        span fits inside the window again.
      * The number of failures between the markers is the count inside the
        window at that moment. We remember the biggest count we ever see.
    """
    best_size = 0
    best_start = 0
    left = 0

    for right in range(len(failed_events)):
        # Shrink the window from the left until it is no wider than allowed.
        while seconds_between(failed_events[left], failed_events[right]) > window_seconds:
            left += 1

        size = right - left + 1          # failures currently inside the window
        if size > best_size:
            best_size = size
            best_start = left

    return failed_events[best_start:best_start + best_size]


# ---------------------------------------------------------------------------
# Step 3: severity
# ---------------------------------------------------------------------------

def classify_severity(burst_failures, username_count, success_after_burst, threshold):
    """Return LOW, MEDIUM, HIGH or CRITICAL. The rules are checked top to bottom:

    CRITICAL : the same IP had a SUCCESSFUL login with a timestamp strictly
               after the burst; equal timestamps do not establish ordering
               (the guessing may have worked - highest priority to review)
    HIGH     : failures >= 4 x threshold, OR 3 or more different usernames tried
    MEDIUM   : failures >= 2 x threshold
    LOW      : flagged, but only just over the threshold
    """
    if success_after_burst:
        return "CRITICAL"
    elif burst_failures >= 4 * threshold or username_count >= 3:
        return "HIGH"
    elif burst_failures >= 2 * threshold:
        return "MEDIUM"
    else:
        return "LOW"


# ---------------------------------------------------------------------------
# Step 4: put it all together
# ---------------------------------------------------------------------------

def severity_sort_key(record):
    """Sort key: highest severity first, then most failures. A TUPLE is compared
    item by item, so severity decides first and failures break ties."""
    return (SEVERITY_RANK[record["severity"]], record["burst_failures"])


def detect_bruteforce(events, threshold=DEFAULT_THRESHOLD,
                      window_seconds=DEFAULT_WINDOW_SECONDS):
    """Return a LIST of dictionaries, one per flagged IP (most severe first).

    Each dictionary contains:
        ip, total_attempts, failed_attempts, successful_attempts,
        first_seen, last_seen            (whole activity of this IP)
        burst_failures, burst_start, burst_end, time_span_seconds,
        targeted_usernames               (the strongest burst only)
        success_after_burst, severity
    """
    if threshold < 1 or window_seconds < 1:
        raise ValueError("Threshold and time window must both be at least 1")

    flagged = []
    events_by_ip = group_events_by_ip(events)

    for ip, ip_events in events_by_ip.items():
        ip_events = sorted(ip_events, key=get_timestamp)   # oldest first

        # Split this IP's events into failed and successful lists.
        failed_events = []
        successful_events = []
        for event in ip_events:
            if event["result"] == FAILED:
                failed_events.append(event)
            elif event["result"] == SUCCESS:
                successful_events.append(event)

        burst = find_strongest_burst(failed_events, window_seconds)

        if len(burst) < threshold:
            continue                       # not suspicious: go to the next IP

        burst_start = burst[0]["timestamp"]
        burst_end = burst[-1]["timestamp"]

        # SET of usernames targeted during the burst (a set removes duplicates).
        usernames = set()
        for event in burst:
            if event["username"] is not None:      # skip missing usernames
                usernames.add(event["username"])

        # Timestamps have one-second precision, so equal timestamps do not
        # establish ordering. Only a strictly later success is "after" the burst.
        success_after_burst = False
        for event in successful_events:
            if event["timestamp"] > burst_end:
                success_after_burst = True

        flagged.append({
            "ip": ip,
            "total_attempts": len(ip_events),
            "failed_attempts": len(failed_events),
            "successful_attempts": len(successful_events),
            "first_seen": ip_events[0]["timestamp"],
            "last_seen": ip_events[-1]["timestamp"],
            "burst_failures": len(burst),
            "burst_start": burst_start,
            "burst_end": burst_end,
            "time_span_seconds": int((burst_end - burst_start).total_seconds()),
            "targeted_usernames": sorted(usernames),   # list: JSON cannot store sets
            "success_after_burst": success_after_burst,
            "severity": classify_severity(len(burst), len(usernames),
                                          success_after_burst, threshold),
        })

    flagged.sort(key=severity_sort_key, reverse=True)
    return flagged


# ---------------------------------------------------------------------------
# Quick manual test:
#   python detector.py data\auth_mixed.log ssh 5 60
#   (arguments: file, format, threshold, window in seconds)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    from log_parser import parse_log_file

    path = "data/auth_mixed.log"
    chosen_format = "ssh"
    chosen_threshold = DEFAULT_THRESHOLD
    chosen_window = DEFAULT_WINDOW_SECONDS
    if len(sys.argv) > 1:
        path = sys.argv[1]
    if len(sys.argv) > 2:
        chosen_format = sys.argv[2]
    if len(sys.argv) > 3:
        chosen_threshold = int(sys.argv[3])
    if len(sys.argv) > 4:
        chosen_window = int(sys.argv[4])

    parsed_events, _rejected = parse_log_file(path, chosen_format)
    results = detect_bruteforce(parsed_events, chosen_threshold, chosen_window)

    print(f"File: {path}   Threshold: {chosen_threshold} failures in {chosen_window}s")
    print(f"Events analysed: {len(parsed_events)}   Flagged IPs: {len(results)}")
    for record in results:
        print("-" * 60)
        print(f"IP: {record['ip']}")
        print(f"Severity: {record['severity']}")
        print(f"Failed attempts in burst: {record['burst_failures']}")
        print(f"Time span: {record['time_span_seconds']} seconds "
              f"({record['burst_start']} -> {record['burst_end']})")
        print(f"Targeted usernames: {', '.join(record['targeted_usernames'])}")
        print(f"Total attempts: {record['total_attempts']} "
              f"(failed {record['failed_attempts']}, "
              f"successful {record['successful_attempts']})")
        print(f"Successful login after burst: {record['success_after_burst']}")
