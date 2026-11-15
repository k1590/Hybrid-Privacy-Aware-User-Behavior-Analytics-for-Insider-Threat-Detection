"""train_model.py

Pipeline runner using the shared risk_engine.

1. Load data/final_features.csv (raw aggregates, REAL CERT user IDs).
2. BASELINE EXPERIMENT (explicitly labelled): RandomForest on the rule-derived
   label (risk_score > 2). This task is LEAKY by construction (the label is a
   deterministic function of the features) and is kept ONLY as a sanity-check
   experiment. It is never presented as real-world detection accuracy.
3. Out-of-fold ML probability + out-of-fold IsolationForest continuous
   anomaly scores (fit on training folds only).
4. Temporal user profiles (30d baseline vs 7d recent) from the daily table.
5. Continuous hybrid risk via risk_engine; categorical final_risk for display.
6. Per-user behavioral drift (recent vs own historical baseline).
7. Production scaler + RandomForest + IsolationForest fitted on the 80%
   TRAINING split only, saved for inference (app, simulator).
8. SHAP explanation of the production model (class 1) + risk distribution.
"""

import json
import os
import pickle
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import shap

from risk_engine import (
    build_rule_label,
    calculate_drift_score,
    calculate_global_anomaly,
    calculate_hybrid_risk,
    calculate_ml_score,
    calculate_profile_anomaly,
    feature_matrix,
    fit_production_model,
    generate_alert,
    load_daily_activity,
    RANDOM_STATE,
)
from user_profiles import ProfileStore, build_temporal_profiles

RESULTS_DIR = Path("results")
MODEL_DIR = RESULTS_DIR / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)


def main():
    print("=" * 60)
    print("TRAIN MODEL (shared risk engine pipeline)")
    print("=" * 60)

    df = pd.read_csv("data/final_features.csv")
    df["user"] = df["user"].astype(str)
    print(f"users: {len(df)}, unique user IDs: {df['user'].nunique()}")

    daily = load_daily_activity()
    print(f"daily rows: {len(daily)}")

    # ---------- baseline experiment (LEAKY, labelled as such) ----------
    df = build_rule_label(df)
    feats = feature_matrix(df)
    X = df[feats]
    y = df["label"].to_numpy()
    print(f"\n[baseline experiment] features: {len(feats)}, "
          f"positives: {int(y.sum())}/{len(y)}")

    print("\n[1/6] Out-of-fold ML probabilities (5-fold) ...")
    df["ml_prob"], _ = calculate_ml_score(X, y)

    print("[2/6] Out-of-fold IsolationForest anomaly scores ...")
    df["global_anomaly_score"], df["global_anomaly"] = calculate_global_anomaly(X)

    print("[3/6] Temporal user profiles (30d baseline vs 7d recent) ...")
    # Preserve operator-entered shift schedules and login-pattern fields
    # instead of replacing the whole profile store on every retrain.
    existing_store = ProfileStore("data")
    existing_store.load()
    profiles = build_temporal_profiles(daily, store=existing_store)
    print(f"  profiles with temporal baseline: "
          f"{sum(1 for p in profiles.profiles.values() if p.baseline_features)}")
    prof = calculate_profile_anomaly(daily, profiles.profiles)
    df = df.merge(prof, on="user", how="left")
    df["profile_anomaly"] = df["profile_anomaly"].fillna(0.0)
    df["profile_anomaly_flag"] = df["profile_anomaly_flag"].fillna(0).astype(int)
    df["profile_confidence"] = df["profile_confidence"].fillna(0.0)
    df["adaptive_profile_weight"] = 0.25
    print(f"  profile anomalies flagged: {int(df['profile_anomaly_flag'].sum())}")

    print("[4/6] Continuous hybrid risk ...")
    df = calculate_hybrid_risk(df)

    print("[5/6] Per-user behavioral drift ...")
    drift_rows = []
    for uid in df["user"]:
        z, bm, rm = calculate_drift_score(daily, None, uid, feature="logons")
        drift_rows.append((uid, z, bm, rm))
    drift = pd.DataFrame(drift_rows, columns=["user", "drift_score",
                                              "baseline_login", "recent_login"])
    df = df.merge(drift, on="user", how="left")
    df["drift_score"] = df["drift_score"].fillna(0.0)
    df["baseline_login"] = df["baseline_login"].fillna(0.0)
    df["drift_flag"] = (df["drift_score"].abs() > 1.0).astype(int)
    print(f"  users with |drift| > 1 sigma: {int(df['drift_flag'].sum())}")

    df["alert"] = df["final_risk"].apply(generate_alert)

    # ---------- production models (fitted on 80% train split ONLY) ----------
    print("[6/6] Production models (fit on 80% training split only) ...")
    scaler, rf, X_train, X_test, y_train, y_test = fit_production_model(
        X, y, random_state=RANDOM_STATE)
    iso = __import__("sklearn.ensemble", fromlist=["IsolationForest"]).IsolationForest(
        contamination=0.05, random_state=RANDOM_STATE)
    iso.fit(scaler.transform(X_train))

    with open(MODEL_DIR / "scaler.pkl", "wb") as fh:
        pickle.dump(scaler, fh)
    with open(MODEL_DIR / "rf_model.pkl", "wb") as fh:
        pickle.dump(rf, fh)
    with open(MODEL_DIR / "iso_model.pkl", "wb") as fh:
        pickle.dump(iso, fh)

    # ---------- baseline experiment report (labelled as leaky) ----------
    from sklearn.metrics import accuracy_score, classification_report

    tr_acc = accuracy_score(y_train, rf.predict(scaler.transform(X_train)))
    te_acc = accuracy_score(y_test, rf.predict(scaler.transform(X_test)))
    print("\n" + "#" * 60)
    print("# BASELINE EXPERIMENT (RULE-DERIVED LABEL — LEAKY BY CONSTRUCTION)")
    print("# This is NOT real-world detection performance.")
    print("#" * 60)
    print(f"train accuracy {tr_acc:.4f} | test accuracy {te_acc:.4f}")
    print(classification_report(y_test, rf.predict(scaler.transform(X_test))))

    # ---------- SHAP (production model, class 1) ----------
    print("\nSHAP explanation...")
    X_train_s = scaler.transform(X_train)
    explainer = shap.TreeExplainer(rf)
    shap_values = explainer.shap_values(X_train_s)
    if isinstance(shap_values, list):
        sv1 = shap_values[1]
    else:
        sv1 = shap_values[:, :, 1]
    mean_abs = np.abs(sv1).mean(axis=0)
    shap_imp = pd.DataFrame({"feature": feats, "mean_abs_shap": mean_abs})
    shap_imp = shap_imp.sort_values("mean_abs_shap", ascending=False)
    shap_imp.to_csv(RESULTS_DIR / "shap_importances.csv", index=False)
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    shap.summary_plot(sv1, X_train_s, feature_names=feats, show=False,
                      max_display=20)
    plt.savefig(RESULTS_DIR / "shap_summary.png", dpi=150, bbox_inches="tight")
    plt.close()
    print("saved results/shap_summary.png + results/shap_importances.csv")

    # ---------- risk distribution ----------
    plt.figure(figsize=(8, 4))
    counts = df["final_risk"].value_counts().sort_index()
    counts.plot(kind="bar", color=["#22c55e", "#f59e0b", "#ef4444"])
    plt.title("User Risk Distribution (Hybrid)")
    plt.xlabel("Risk Level"); plt.ylabel("Users")
    plt.xticks(rotation=0)
    plt.tight_layout()
    plt.savefig(RESULTS_DIR / "risk_distribution.png", dpi=150)
    plt.close()
    print(f"\nRisk distribution:\n{counts.to_string()}")

    # ---------- outputs ----------
    out_cols = (["user"] + feats +
                ["risk_score", "label", "ml_prob", "global_anomaly",
                 "global_anomaly_score", "profile_anomaly",
                 "profile_anomaly_flag", "profile_confidence",
                 "ml_score", "adaptive_profile_weight", "hybrid_risk",
                 "final_risk", "baseline_login", "drift_score", "drift_flag",
                 "alert"])
    df[out_cols].to_csv(RESULTS_DIR / "final_output.csv", index=False)
    print(f"\nSaved results/final_output.csv ({len(df)} users, real IDs)")

    provenance = {
        "pipeline": "explore_data.py (full dataset, chunked) -> risk_engine.py",
        "features": feats,
        "ml": "RandomForest n=100, 5-fold OOF predict_proba",
        "global_anomaly": "IsolationForest contamination=0.05, 5-fold OOF, "
                          "continuous score_samples normalized on train fold",
        "profile": "temporal 30d baseline vs 7d recent z-scores",
        "hybrid": "ml*0.5 + global*0.25*2 + profile*0.25*2 (continuous, "
                  "unclipped; final_risk thresholds 0.5/1.5 display only)",
        "drift": "recent 7d mean vs own 30d baseline mean, /baseline std",
        "baseline_experiment": {
            "label": "risk_score > 2 rule (LEAKY by construction)",
            "train_accuracy": round(float(tr_acc), 4),
            "test_accuracy": round(float(te_acc), 4),
            "note": "NOT real-world performance; measures rule reconstruction",
        },
        "production_models": "scaler/rf/iso fitted on 80% training split only",
    }
    with open(RESULTS_DIR / "model_provenance.json", "w") as fh:
        json.dump(provenance, fh, indent=2)

    print("\nFINAL OUTPUT READY")


if __name__ == "__main__":
    sys.exit(main())
