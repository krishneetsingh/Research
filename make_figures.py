"""
Draws two figures from the result files (needs matplotlib: pip install matplotlib).
    python make_figures.py            uses results_detection_summary.csv and results_false_alarms_summary.csv
    python make_figures.py --gap 10   choose the maximum gap g shown in Figure 1
"""
import argparse
import csv
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ap = argparse.ArgumentParser()
ap.add_argument("--gap", type=int, default=3)
args = ap.parse_args()

det = list(csv.DictReader(open("results_detection_summary.csv", encoding="utf-8")))
fa = list(csv.DictReader(open("results_false_alarms_summary.csv", encoding="utf-8")))
filters = [r["filter"] for r in det if r["fragments_k"] == "1"]

# Figure 1: detection rate by filter, for fragments k = 2, 3, 4
fig, axes = plt.subplots(2, 2, figsize=(11, 7), sharey=True)
for ri, strat in enumerate(["random", "evasive"]):
    for ci, mode in enumerate(["same", "multi"]):
        ax = axes[ri][ci]
        for k in ["2", "3", "4"]:
            rows = {r["filter"]: r for r in det if r["fragments_k"] == k and r["max_gap_g"] == str(args.gap)
                    and r["source_mode"] == mode and r["strategy"] == strat}
            y = [float(rows[f]["detection_rate_pct"]) for f in filters]
            lo = [float(rows[f]["detection_rate_pct"]) - float(rows[f]["ci95_low_pct"]) for f in filters]
            hi = [float(rows[f]["ci95_high_pct"]) - float(rows[f]["detection_rate_pct"]) for f in filters]
            ax.errorbar(range(len(filters)), y, yerr=[lo, hi], marker="o", capsize=2, label="k = %s fragments" % k)
        ax.set_title("%s split, %s source (gap <= %d)" % (strat, mode, args.gap), fontsize=10)
        ax.set_xticks(range(len(filters)))
        ax.set_xticklabels(filters, rotation=45, ha="right", fontsize=8)
        ax.set_ylim(-3, 103)
        ax.grid(alpha=.3)
        if ci == 0:
            ax.set_ylabel("Detection rate (%)")
        if ri == 0 and ci == 0:
            ax.legend(fontsize=8)
fig.suptitle("Detection of fragmented canary payloads by filter (95% Wilson intervals)")
fig.tight_layout()
fig.savefig("figure_detection.png", dpi=200)

# Figure 2: false alarms per 1000 benign entries
fig, ax = plt.subplots(figsize=(8, 4.5))
configs = sorted({(r["hard_negative_rate"], r["wrapped_share"]) for r in fa})
width = 0.8 / len(configs)
for i, (hn, wrap) in enumerate(configs):
    vals = {r["filter"]: float(r["alerts_per_1000_entries"]) for r in fa
            if r["hard_negative_rate"] == hn and r["wrapped_share"] == wrap}
    ax.bar([x + i * width for x in range(len(filters))], [vals[f] for f in filters], width,
           label="hard negatives %s, wrapped share %s" % (hn, wrap))
ax.set_xticks([x + width for x in range(len(filters))])
ax.set_xticklabels(filters, rotation=45, ha="right", fontsize=8)
ax.set_ylabel("Alerts per 1000 benign entries")
ax.set_title("False alarms on benign synthetic logs")
ax.set_ylim(0, max(float(r["alerts_per_1000_entries"]) for r in fa) * 1.45)
ax.legend(fontsize=8, loc="upper center", ncol=1)
ax.grid(alpha=.3, axis="y")
fig.tight_layout()
fig.savefig("figure_false_alarms.png", dpi=200)
print("Saved figure_detection.png and figure_false_alarms.png")
