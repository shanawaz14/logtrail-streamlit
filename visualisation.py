"""visualisation.py - matplotlib charts, each answering ONE investigative question.

    1. attempts_timeline.png : "When did authentication activity increase?"
    2. top_ips.png           : "Which IP addresses generated the most failed attempts?"
    3. login_results.png     : "What proportion of authentication attempts failed?"

Charts are saved as PNG files in the charts/ folder (GENERATED OUTPUT, never in
data/). Nothing here touches the evidence.
"""

from datetime import timedelta
from pathlib import Path

import matplotlib

# "Agg" draws straight to image files and needs no window. This makes chart
# creation reliable in tests and on machines without a display.
matplotlib.use("Agg")

import matplotlib.dates as mdates          # noqa: E402  (must come after matplotlib.use)
import matplotlib.pyplot as plt            # noqa: E402
from matplotlib.patches import Patch       # noqa: E402
from matplotlib.ticker import MaxNLocator  # noqa: E402

from analysis import (                     # noqa: E402
    activity_over_time,
    overall_summary,
    suspicious_activity_over_time,
    top_attacking_ips,
)
from log_parser import FAILED, SUCCESS     # noqa: E402

# If the evidence covers 3 hours or less, group activity into 5-minute steps,
# otherwise per hour. (A short log grouped per hour would be a single dot.)
SHORT_SPAN = timedelta(hours=3)

# Dark graphite and lime palette shared with the Streamlit workspace.
RED = "#FF765E"
GREEN = "#B4F53C"
GREY = "#7E8980"
PLOT_BG = "#111412"
AXES_BG = "#191E1A"
PLOT_TEXT = "#EAF0E8"
PLOT_BORDER = "#374039"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def require_events(df):
    """Stop with a clear message if there is nothing to draw."""
    if df.empty:
        raise ValueError("No events to chart")


def choose_time_step(df):
    """Pick how to group time on the timeline.

    Returns a tuple: (pandas_frequency, description_for_the_axis_label).
    """
    require_events(df)
    span = df["timestamp"].max() - df["timestamp"].min()
    if span <= SHORT_SPAN:
        return "5min", "5 minutes"
    return "h", "hour"


def build_title(main_title, evidence_name):
    """Chart title, with the evidence file name on a second line if given."""
    if evidence_name:
        return f"{main_title}\nEvidence: {evidence_name}"
    return main_title


def save_figure(fig, output_folder, file_name):
    """Save a figure as PNG on the dark LogTrail canvas."""
    folder = Path(output_folder)
    folder.mkdir(parents=True, exist_ok=True)      # missing output folder is fine
    file_path = folder / file_name
    fig.patch.set_facecolor(PLOT_BG)
    for ax in fig.axes:
        ax.set_facecolor(AXES_BG)
        ax.title.set_color(PLOT_TEXT)
        ax.xaxis.label.set_color(PLOT_TEXT)
        ax.yaxis.label.set_color(PLOT_TEXT)
        ax.tick_params(colors=PLOT_TEXT)
        for spine in ax.spines.values():
            spine.set_edgecolor(PLOT_BORDER)
        legend = ax.get_legend()
        if legend is not None:
            frame = legend.get_frame()
            frame.set_facecolor(PLOT_BG)
            frame.set_edgecolor(PLOT_BORDER)
    fig.tight_layout()
    fig.savefig(file_path, dpi=150, bbox_inches="tight", facecolor=PLOT_BG)
    plt.close(fig)                                  # free memory
    return file_path


# ---------------------------------------------------------------------------
# Chart 1: attempts over time (line chart)
# ---------------------------------------------------------------------------

def plot_attempts_timeline(df, flagged, output_folder="charts", evidence_name=""):
    """Line chart of failed and successful logins over time.

    Question answered: "When did authentication activity increase?"
    The shaded area shows failed logins from IPs flagged by the detection rule.
    """
    require_events(df)
    freq, step_text = choose_time_step(df)
    activity = activity_over_time(df, freq)
    suspicious = suspicious_activity_over_time(df, flagged, freq)

    fig, ax = plt.subplots(figsize=(10, 5))
    ax.plot(activity.index, activity[FAILED], marker="o", color=RED,
            label="Failed logins")
    ax.plot(activity.index, activity[SUCCESS], marker="o", color=GREEN,
            label="Successful logins")
    if suspicious.sum() > 0:                        # only shade if something was flagged
        ax.fill_between(suspicious.index, suspicious.values, color=RED, alpha=0.2,
                        label="Failed logins from flagged IPs")

    # Label the busiest period so the reader does not have to guess the value.
    peak_time = activity[FAILED].idxmax()
    peak_value = int(activity[FAILED].max())
    if peak_value > 0:
        ax.annotate(f"Peak: {peak_value} failed\n({peak_time:%H:%M})",
                    xy=(peak_time, peak_value), xytext=(15, -5),
                    textcoords="offset points", arrowprops={"arrowstyle": "->"})

    first_day = df["timestamp"].min().date()
    last_day = df["timestamp"].max().date()
    if first_day == last_day:
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
        x_label = f"Time on {first_day} (grouped per {step_text})"
    else:
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%d %b %H:%M"))
        x_label = f"Time (grouped per {step_text})"

    ax.set_title(build_title("Authentication Attempts Over Time", evidence_name))
    ax.set_xlabel(x_label)
    ax.set_ylabel("Number of login attempts")
    ax.margins(y=0.25)                              # headroom so labels/legend do not collide
    ax.set_ylim(bottom=-0.05 * max(peak_value, 1))  # keep zero visible, not on the border
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))    # whole numbers only
    ax.grid(alpha=0.3)
    ax.legend()
    fig.autofmt_xdate()                             # tilt the time labels so they fit
    return save_figure(fig, output_folder, "attempts_timeline.png")


# ---------------------------------------------------------------------------
# Chart 2: top attacking IPs (bar chart)
# ---------------------------------------------------------------------------

def plot_top_ips(df, flagged, output_folder="charts", evidence_name="", how_many=5):
    """Horizontal bar chart of the IPs with the most failed logins.

    Question answered: "Which IP addresses generated the most failed attempts?"
    Red bars were also flagged by the brute-force rule; grey bars were not.
    """
    require_events(df)
    top = top_attacking_ips(df, how_many)

    fig, ax = plt.subplots(figsize=(9, 5))
    ax.set_title(build_title(f"Top {how_many} IP Addresses by Failed Logins", evidence_name))

    if top.empty:
        ax.text(0.5, 0.5, "No failed logins in this evidence", ha="center", va="center",
                transform=ax.transAxes, fontsize=12)
        ax.set_axis_off()
    else:
        flagged_ips = {record["ip"] for record in flagged}          # SET for fast lookup
        colours = []
        for ip in top["ip"]:
            if ip in flagged_ips:
                colours.append(RED)
            else:
                colours.append(GREY)

        bars = ax.barh(list(top["ip"]), list(top["failed_logins"]), color=colours)
        ax.bar_label(bars, padding=3)               # print the number at the end of each bar
        ax.invert_yaxis()                           # biggest bar at the top
        ax.margins(x=0.12)                          # room for the number labels
        ax.xaxis.set_major_locator(MaxNLocator(integer=True))
        ax.set_xlabel("Failed login attempts")
        ax.set_ylabel("IP address")
        ax.grid(axis="x", alpha=0.3)
        ax.legend(handles=[Patch(color=RED, label="Flagged by detection rule"),
                           Patch(color=GREY, label="Not flagged")],
                  loc="lower right")

    return save_figure(fig, output_folder, "top_ips.png")


# ---------------------------------------------------------------------------
# Chart 3: successful vs failed (pie chart)
# ---------------------------------------------------------------------------

def plot_login_results(df, output_folder="charts", evidence_name=""):
    """Pie chart of successful versus failed logins.

    Question answered: "What proportion of authentication attempts failed?"
    """
    require_events(df)
    summary = overall_summary(df)
    successful = summary["successful_logins"]
    failed = summary["failed_logins"]
    total = summary["total_attempts"]

    def slice_label(percent):
        """Text inside each slice: percentage and the actual count."""
        if percent == 0:
            return ""
        return f"{percent:.1f}%\n({round(percent * total / 100)})"

    fig, ax = plt.subplots(figsize=(7, 6))
    wedges, _texts, _autotexts = ax.pie(
        [successful, failed], colors=[GREEN, RED], autopct=slice_label,
        startangle=90, counterclock=False,
        wedgeprops={"edgecolor": PLOT_BG}, textprops={"fontsize": 12, "color": PLOT_TEXT},
    )
    ax.legend(wedges, [f"Successful ({successful})", f"Failed ({failed})"],
              title="Login result", loc="upper center", bbox_to_anchor=(0.5, 0.0), ncol=2)
    ax.set_title(build_title(f"Successful vs Failed Logins (total: {total})", evidence_name))
    ax.axis("equal")                                # keep the pie circular
    return save_figure(fig, output_folder, "login_results.png")


# ---------------------------------------------------------------------------
# All three together
# ---------------------------------------------------------------------------

def generate_all_charts(df, flagged, output_folder="charts", evidence_name=""):
    """Create the three charts and return a LIST of the saved file paths."""
    require_events(df)
    return [
        plot_attempts_timeline(df, flagged, output_folder, evidence_name),
        plot_top_ips(df, flagged, output_folder, evidence_name),
        plot_login_results(df, output_folder, evidence_name),
    ]


# ---------------------------------------------------------------------------
# Quick manual demo:  python visualisation.py data\auth_mixed.log ssh [output_folder]
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    from analysis import events_to_dataframe
    from detector import detect_bruteforce
    from log_parser import parse_log_file

    path = "data/auth_mixed.log"
    chosen_format = "ssh"
    folder = "charts"
    if len(sys.argv) > 1:
        path = sys.argv[1]
    if len(sys.argv) > 2:
        chosen_format = sys.argv[2]
    if len(sys.argv) > 3:
        folder = sys.argv[3]

    parsed_events, _rejected = parse_log_file(path, chosen_format)
    events_table = events_to_dataframe(parsed_events)
    flagged_ips = detect_bruteforce(parsed_events)

    for saved_path in generate_all_charts(events_table, flagged_ips, folder, Path(path).name):
        print(f"Saved: {saved_path}")
