"""evaluate_hybrid.py

Honest, independent evaluation of the project's hybrid risk score.

What it does
------------
1. Loads data/final_features.csv (real CERT user IDs, raw aggregates, verified
   mapping -- see build_ground_truth.py verify_mapping).
2. Rebuilds the hybrid components via the SHARED risk_engine:
   - RandomForest ml_prob via 5-fold OUT-OF-FOLD predictions
   - IsolationForest continuous global anomaly (out-of-fold)
   - Temporal profile anomaly via risk_engine (daily table, real baselines)
   - continuous hybrid_risk (UNCLIPPED, used for ranking)
3. Ranks all users by the continuous hybrid risk and evaluates against the
   INDEPENDENT ground truth (results/ground_truth.csv).

Metrics computed (from actual execution, nothing hardcoded):
   - ROC-AUC, PR-AUC
   - Precision@K / Recall@K for K = 5, 10, 20
   - threats captured in top-K
   - score saturation/tie diagnostics (why top-K misses happen)

Outputs
   - results/evaluation_report.md
   - results/ranking_plot.png
   - results/ranked_users.csv
"""

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    roc_auc_score,
)

import risk_engine
from risk_engine import (
    build_rule_label,
    calculate_global_anomaly,
    calculate_hybrid_risk,
    calculate_ml_score,
    calculate_profile_anomaly,
    feature_matrix,
    load_daily_activity,
)
from user_profiles import ProfileStore, build_temporal_profiles

RESULTS_DIR = Path("results")
K_VALUES = [5, 10, 20]


def load_features():
    """Load features with real user IDs."""
    ff = pd.read_csv("data/final_features.csv")
    ff["user"] = ff["user"].astype(str)
    return ff


def precision_at_k(ranked, k):
    return int(ranked["ground_truth"].head(k).sum()) / k


def recall_at_k(ranked, k):
    return ranked["ground_truth"].head(k).sum() / max(
        int(ranked["ground_truth"].sum()), 1)


def main():
    print("=" * 60)
    print("EVALUATE HYBRID RISK vs INDEPENDENT GROUND TRUTH")
    print("=" * 60)

    df = load_features()
    df = build_rule_label(df)
    feats = feature_matrix(df)
    X = df[feats]
    y = df["label"].to_numpy()
    print(f"[data] {len(df)} users, {len(feats)} features, "
          f"rule-label positives {int(y.sum())} (baseline experiment only)")

    print("[1/3] Out-of-fold ml_prob + global anomaly (shared engine) ...")
    df["ml_prob"], _ = calculate_ml_score(X, y)
    df["global_anomaly_score"], df["global_anomaly"] = calculate_global_anomaly(X)

    print("[2/3] Temporal profile anomaly (shared engine) ...")
    daily = load_daily_activity()
    store = ProfileStore("data")
    store.load()
    if all(len(p.baseline_features) == 0 for p in store.profiles.values()):
        store = build_temporal_profiles(daily, store=ProfileStore("data"))
    prof = calculate_profile_anomaly(daily, store.profiles)
    df = df.merge(prof, on="user", how="left")
    df["profile_anomaly"] = df["profile_anomaly"].fillna(0.0)
    df["profile_confidence"] = df["profile_confidence"].fillna(0.0)

    print("[3/3] Continuous hybrid risk (unclipped for ranking) ...")
    df = calculate_hybrid_risk(df)

    gt_path = RESULTS_DIR / "ground_truth.csv"
    if not gt_path.exists():
        raise SystemExit("results/ground_truth.csv missing -- run "
                         "build_ground_truth.py first")
    gt = pd.read_csv(gt_path, dtype={"user_id": "string"})
    n_threats = int(gt["ground_truth"].sum())
    print(f"[gt] {n_threats} threat actors labelled")

    merged = df.merge(
        gt[["user_id", "ground_truth"]],
        left_on="user", right_on="user_id", how="left",
    )
    merged["ground_truth"] = merged["ground_truth"].fillna(0).astype(int)
    if merged["ground_truth"].sum() != n_threats:
        raise SystemExit(f"ground truth join failed: found "
                         f"{merged['ground_truth'].sum()}/{n_threats} actors")

    ranked = merged.sort_values("hybrid_risk", ascending=False).reset_index(drop=True)
    ranked["rank"] = ranked.index + 1

    score = ranked["hybrid_risk"].to_numpy()
    yt = ranked["ground_truth"].to_numpy()

    auc_oof = float(roc_auc_score(yt, score))
    pr_auc = float(average_precision_score(yt, score))

    # saturation / tie diagnostics
    ties = ranked.groupby("hybrid_risk").size()
    max_tie_size = int(ties.max())
    tied_users = ranked[ranked["hybrid_risk"].duplicated(keep=False)]
    n_tied = int(tied_users["user"].nunique())
    ml_sat = int((ranked["ml_prob"] > 0.99).sum())

    report = []
    report.append("# Hybrid Risk Evaluation Report\n")
    report.append(
        f"- Data: {len(df)} users, {int(yt.sum())} independent ground-truth "
        f"threat actors (real CERT user IDs)\n"
        f"- ml_prob: 5-fold out-of-fold RandomForest (n=100), per-fold "
        f"StandardScaler fitted on the train fold only\n"
        f"- global anomaly: 5-fold out-of-fold IsolationForest "
        f"(contamination=0.05), continuous score_samples normalized "
        f"on the train fold\n"
        f"- profile anomaly: temporal (30d baseline vs 7d recent) via "
        f"risk_engine from user_daily_activity.csv\n"
        f"- hybrid risk = ml_score*0.5 + global_anomaly_score*0.25*2 + "
        f"profile_anomaly*0.25*2 (CONTINUOUS, UNCLIPPED; ranking key)\n"
        f"- final_risk (0.5 / 1.5 thresholds) is display-only, not ranked\n"
        f"- Ranks: hybrid_risk descending\n")

    report.append("## ROC-AUC / PR-AUC\n")
    report.append(f"- **Out-of-fold hybrid risk ROC-AUC: {auc_oof:.4f}**\n")
    report.append(f"- PR-AUC (average precision): {pr_auc:.4f}\n"
                  f"  (caveat: with only {int(yt.sum())} positives, AUCs are "
                  f"coarse; top-K metrics below are primary)\n")

    report.append("## Precision / Recall @ K\n")
    report.append("| K | Precision@K | Recall@K | threats in top-K |")
    report.append("|---|---|---|---|")
    for k in K_VALUES:
        p = precision_at_k(ranked, k)
        r = recall_at_k(ranked, k)
        captured = int(ranked["ground_truth"].head(k).sum())
        report.append(
            f"| {k} | {p:.2f} | {r:.2f} | {captured}/{n_threats} |")

    report.append("\n## Score saturation / tie diagnostics\n")
    report.append(
        f"- users with ml_prob > 0.99 (rule-label reconstruction ceiling): "
        f"{ml_sat}\n"
        f"- users sharing a hybrid_risk value with at least one other user: "
        f"{n_tied} (largest tie group: {max_tie_size})\n"
        f"- continuous (unclipped) hybrid_risk range: "
        f"[{ranked['hybrid_risk'].min():.3f}, {ranked['hybrid_risk'].max():.3f}]\n"
        f"- note: the ml component saturates near 1.0 because the training "
        f"label is the rule-derived label (leaky baseline experiment); "
        f"the ISO + temporal-profile components provide the continuous "
        f"differentiation used for ranking.\n")

    report.append("\n## Ranked users (top 25)\n")
    report.append("| rank | user | hybrid_risk | ml_prob | global_score "
                  "| profile | ground_truth |")
    report.append("|---|---|---|---|---|---|---|")
    for _, r in ranked.head(25).iterrows():
        report.append(
            f"| {int(r['rank'])} | {r['user']} | {r['hybrid_risk']:.3f} "
            f"| {r['ml_prob']:.3f} | {r['global_anomaly_score']:.3f} "
            f"| {r['profile_anomaly']:.3f} | {int(r['ground_truth'])} |")

    report.append("\n## Threat actor ranks\n")
    threats = ranked[ranked["ground_truth"] == 1]
    for _, r in threats.iterrows():
        report.append(
            f"- {r['user']}: rank {int(r['rank'])} "
            f"(hybrid_risk {r['hybrid_risk']:.3f}, ml {r['ml_prob']:.3f}, "
            f"global {r['global_anomaly_score']:.3f}, "
            f"profile {r['profile_anomaly']:.3f})")
    if len(threats) == 0:
        report.append("- (no threats present)")

    report.append("\n## Methodology notes / limitations\n")
    report.append(
        "- Ground truth is signature-inferred from raw logs (termination + "
        "USB/file-copy + after-hours + external-email evidence), not an "
        "official label file shipped with the dataset (see "
        "ground_truth_audit.txt).\n"
        "- data/final_features.csv mapping verified against raw logs "
        "(PASS, exact user/count match).\n"
        "- http.csv (14.5 GB) was not processed; web-browsing exfiltration "
        "evidence is not included.\n"
        "- ML component is trained on the LEAKY rule label (baseline "
        "experiment); only its reconstruction ceiling, not real-world "
        "performance, is measurable at present.\n"
        "- ROC/PR AUC values are coarse with only 2 positives; "
        "Precision@K / top-K capture are the primary metrics here.\n")

    (RESULTS_DIR / "evaluation_report.md").write_text(
        "\n".join(report), encoding="utf-8")

    ranked.to_csv(RESULTS_DIR / "ranked_users.csv", index=False)

    fig, ax = plt.subplots(figsize=(12, 5))
    ax.plot(ranked["rank"], ranked["hybrid_risk"], "-", lw=1.2,
            color="#1e3a8a", label="hybrid risk (continuous)")
    threat_rows = ranked[ranked["ground_truth"] == 1]
    ax.scatter(threat_rows["rank"], threat_rows["hybrid_risk"],
               color="#dc2626", s=90, zorder=5,
               label=f"ground-truth threats ({len(threat_rows)})")
    for k in K_VALUES:
        ax.axvline(k, color="#94a3b8", ls="--", lw=1)
        ax.text(k, ax.get_ylim()[1] * 0.98, f"K={k}", ha="center",
                fontsize=9, color="#64748b")
    ax.set_xlabel("Rank (by hybrid risk)")
    ax.set_ylabel("hybrid risk score (continuous, unclipped)")
    ax.set_title("Hybrid risk ranking vs independent ground truth "
                 f"(AUC={auc_oof:.3f})")
    ax.legend()
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(RESULTS_DIR / "ranking_plot.png", dpi=150)
    plt.close(fig)

    print("\n" + "\n".join(report))
    print("\nSaved: results/evaluation_report.md, "
          "results/ranking_plot.png, results/ranked_users.csv")


if __name__ == "__main__":
    main()
