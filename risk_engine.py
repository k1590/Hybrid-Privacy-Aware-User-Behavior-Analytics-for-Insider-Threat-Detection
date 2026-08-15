"""risk_engine.py

Single shared hybrid risk engine for the insider-threat detection project.

All pipeline stages (train_model.py, realtime_system.py, app.py,
simulator.py) must use this module so there is ONE consistent definition
of hybrid risk.

Hybrid risk formula (unchanged conceptual weights):
    hybrid_risk = ml_score*ML_WEIGHT
                + global_anomaly*GLOBAL_WEIGHT*2
                + profile_anomaly*PROFILE_WEIGHT*2
    ML_WEIGHT=0.5  GLOBAL_WEIGHT=0.25  PROFILE_WEIGHT=0.25

IMPORTANT distinction:
    hybrid_risk   -> CONTINUOUS ranking score (never clipped before ranking)
    final_risk    -> categorical display level (0/1/2) derived from hybrid

Leakage control: ml_prob, global anomaly and scaling are always computed
out-of-fold (fit on training folds only, predict the held-out fold).
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import KFold, train_test_split
from sklearn.preprocessing import StandardScaler

ML_WEIGHT = 0.5
GLOBAL_WEIGHT = 0.25
PROFILE_WEIGHT = 0.25
RANDOM_STATE = 42
N_FOLDS = 5
DRIFT_BASELINE_DAYS = 30
DRIFT_RECENT_DAYS = 7

MODEL_DIR = "results/models"

# Fixed ordered feature list produced by explore_data.py. Inference (app,
# simulator) must build X in exactly this order to match the saved scaler.
ENGINE_FEATURES = [
    "after_hours", "total_logins", "after_hours_ratio", "login_count",
    "high_activity", "unique_pcs", "multi_pc_flag", "email_count",
    "email_anomaly", "avg_email_size", "total_attachments",
    "ext_email_count", "ext_email_bytes", "large_email_count",
    "usb_connects_total", "file_copies_total", "after_hours_file_copies",
    "max_daily_logons", "max_daily_file_copies",
]


def build_rule_label(df):
    """Baseline experiment rule label (train_model.py legacy formula).

    This label is a deterministic function of the features and therefore
    represents a LEAKY supervised task. It is kept ONLY as a documented
    baseline experiment and must never be presented as real-world insider
    threat detection accuracy. The independent evaluation uses the ground
    truth built by build_ground_truth.py instead.
    """
    df = df.copy()
    df["risk_score"] = (
        df["after_hours_ratio"] * 2
        + df["high_activity"] * 2
        + df["multi_pc_flag"] * 2
        + df["email_anomaly"] * 1
    )
    df["label"] = (df["risk_score"] > 2).astype(int)
    return df


def feature_matrix(df, exclude=None):
    """Numeric feature columns used by the ML components."""
    exclude = exclude or [
        "user", "label", "risk_score", "anomaly", "final_risk", "time",
        "ground_truth", "hybrid_risk", "ml_prob", "ml_score",
        "global_anomaly", "global_anomaly_score", "profile_anomaly",
        "profile_anomaly_flag", "profile_confidence", "adaptive_profile_weight",
        "baseline_login", "drift_score", "drift_flag", "alert",
    ]
    return [
        c for c in df.select_dtypes(include=["number"]).columns
        if c not in exclude
    ]


def calculate_ml_score(X, y, n_folds=N_FOLDS, random_state=RANDOM_STATE):
    """Out-of-fold RandomForest predict_proba (n_estimators=100).

    Each fold: StandardScaler fitted on the TRAIN fold only, model fitted on
    the train fold only, probabilities predicted on the held-out fold.
    Returns (oof_ml_prob, fitted_models list).
    """
    X = np.asarray(X, dtype=float)
    y = np.asarray(y)
    oof = np.zeros(len(X))
    models = []
    kf = KFold(n_splits=n_folds, shuffle=True, random_state=random_state)
    for tr, te in kf.split(X):
        scaler = StandardScaler()
        X_tr = scaler.fit_transform(X[tr])
        X_te = scaler.transform(X[te])
        m = RandomForestClassifier(n_estimators=100, random_state=random_state)
        m.fit(X_tr, y[tr])
        oof[te] = m.predict_proba(X_te)[:, 1]
        models.append((scaler, m))
    return oof, models


def calculate_global_anomaly(X, contamination=0.05, n_folds=N_FOLDS,
                             random_state=RANDOM_STATE):
    """Out-of-fold IsolationForest continuous anomaly score.

    score_samples is more negative for more anomalous points. The score is
    min-max normalized using the TRAIN fold's score distribution so the
    normalization is fit on training data only. Returns
    (continuous_score in [0,1], binary_flag) both out-of-fold.
    """
    X = np.asarray(X, dtype=float)
    cont = np.zeros(len(X))
    flags = np.zeros(len(X), dtype=int)
    kf = KFold(n_splits=n_folds, shuffle=True, random_state=random_state)
    for tr, te in kf.split(X):
        scaler = StandardScaler()
        X_tr = scaler.fit_transform(X[tr])
        X_te = scaler.transform(X[te])
        iso = IsolationForest(contamination=contamination,
                              random_state=random_state)
        iso.fit(X_tr)
        s_tr = iso.score_samples(X_tr)
        s_te = iso.score_samples(X_te)
        lo, hi = float(s_tr.min()), float(s_tr.max())
        if hi - lo < 1e-9:
            cont[te] = 0.0
        else:
            cont[te] = np.clip((hi - s_te) / (hi - lo), 0.0, 1.0)
        flags[te] = (iso.predict(X_te) == -1).astype(int)
    return cont, flags


def calculate_profile_anomaly(daily, profiles, feature_cols=None,
                              threshold=2.0, recent_days=DRIFT_RECENT_DAYS):
    """Temporal profile anomaly: max z-score of the user's RECENT (7-day)
    daily rates vs their own HISTORICAL (30-day) baseline.

    Uses the user x day activity table, not the one-row-per-user aggregate,
    so the profile component is a real temporal deviation.
    Returns a DataFrame indexed by user with columns:
        profile_anomaly      - continuous 0..1 (max_z / (threshold*3), clipped)
        profile_anomaly_flag - 1 if max_z > threshold
        profile_confidence   - fraction of features with a usable baseline
    """
    feature_cols = feature_cols or ["logons", "after_hours_logons",
                                    "unique_pcs", "usb_connects",
                                    "file_copies", "emails", "email_bytes"]
    daily = daily.copy()
    daily["user"] = daily["user"].astype(str)

    rows = []
    for uid, group in daily.groupby("user"):
        prof = profiles.get(uid)
        if prof is None or len(prof.baseline_features) == 0:
            rows.append({"user": uid, "profile_anomaly": 0.0,
                         "profile_anomaly_flag": 0, "profile_confidence": 0.0})
            continue
        group = group.sort_values("date")
        end = group["date"].max()
        recent = group[group["date"] > end - pd.Timedelta(days=recent_days)]
        if recent.empty:
            rows.append({"user": uid, "profile_anomaly": 0.0,
                         "profile_anomaly_flag": 0, "profile_confidence": 0.0})
            continue
        zs, usable = [], 0
        for col in feature_cols:
            if col not in prof.baseline_features or col not in recent.columns:
                continue
            bf = prof.baseline_features[col]
            if bf["std"] <= 1e-9:
                continue
            usable += 1
            z = abs((recent[col].astype(float).mean() - bf["mean"]) / bf["std"])
            zs.append(z)
        if not zs:
            rows.append({"user": uid, "profile_anomaly": 0.0,
                         "profile_anomaly_flag": 0, "profile_confidence": 0.0})
            continue
        max_z = max(zs)
        rows.append({
            "user": uid,
            "profile_anomaly": min(max_z / (threshold * 3), 1.0),
            "profile_anomaly_flag": 1 if max_z > threshold else 0,
            "profile_confidence": min(usable / len(feature_cols), 1.0),
        })
    prof_df = pd.DataFrame(rows)
    prof_df["user"] = prof_df["user"].astype(str)
    return prof_df


def calculate_hybrid_risk(df):
    """Continuous hybrid risk + categorical final_risk.

    hybrid_risk is intentionally NOT clipped (it can exceed 2.0); final_risk
    thresholds (0.5 / 1.5) are display categories only.

    Missing components (e.g. an inference-time frame without profile data)
    are treated as 0 so the formula stays defined everywhere.
    """
    for col in ["ml_prob", "global_anomaly_score", "profile_anomaly"]:
        if col not in df.columns:
            df[col] = 0.0
    df["ml_score"] = df["ml_prob"] * 2
    df["hybrid_risk"] = (
        df["ml_score"] * ML_WEIGHT
        + df["global_anomaly_score"] * GLOBAL_WEIGHT * 2
        + df["profile_anomaly"] * PROFILE_WEIGHT * 2
    )
    df["final_risk"] = df["hybrid_risk"].apply(classify_risk_level)
    return df


def classify_risk_level(hybrid_risk):
    """hybrid_risk -> display category: 0 low, 1 suspicious, 2 high."""
    if hybrid_risk >= 1.5:
        return 2
    if hybrid_risk >= 0.5:
        return 1
    return 0


def generate_alert(final_risk):
    """final_risk (int 0/1/2 or string level) -> alert label."""
    if isinstance(final_risk, str):
        return {"low": "Normal", "medium": "Suspicious",
                "high": "HIGH RISK"}.get(str(final_risk).lower(), "Normal")
    if final_risk >= 2:
        return "HIGH RISK"
    if final_risk == 1:
        return "Suspicious"
    return "Normal"


def calculate_drift_score(daily, profiles, user_id,
                          baseline_days=DRIFT_BASELINE_DAYS,
                          recent_days=DRIFT_RECENT_DAYS, feature="logons"):
    """Per-user behavioral drift: recent 7-day mean vs own historical
    30-day baseline mean, in units of the baseline standard deviation.

    This is a REAL per-user drift (not population deviation).
    Returns (drift_z, baseline_mean, recent_mean) or (0, 0, 0) when there is
    not enough history.
    """
    ud = daily[daily["user"] == str(user_id)].sort_values("date")
    if len(ud) < 3:
        return 0.0, 0.0, 0.0
    end = ud["date"].max()
    recent = ud[ud["date"] > end - pd.Timedelta(days=recent_days)]
    baseline = ud[ud["date"] <= end - pd.Timedelta(days=recent_days)]
    baseline = baseline[baseline["date"] > end - pd.Timedelta(days=baseline_days)]
    if len(baseline) < 5 or recent.empty:
        return 0.0, 0.0, 0.0
    b_vals = baseline[feature].astype(float)
    r_vals = recent[feature].astype(float)
    b_mean, b_std = b_vals.mean(), b_vals.std()
    r_mean = r_vals.mean()
    if b_std < 1e-9:
        return 0.0, float(b_mean), float(r_mean)
    z = (r_mean - b_mean) / b_std
    return float(z), float(b_mean), float(r_mean)


def fit_production_model(X, y, test_size=0.2, random_state=RANDOM_STATE):
    """Fit scaler + RandomForest on the 80% training split ONLY.

    Used for inference on new/uploaded/simulated data. The 20% holdout is
    NEVER used for fitting. Returns (scaler, model, X_train, X_test, y_train,
    y_test).
    """
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    model = RandomForestClassifier(n_estimators=100, random_state=random_state)
    model.fit(X_train_s, y_train)
    return scaler, model, X_train, X_test, y_train, y_test


def predict_ml_production(scaler, model, X):
    """Transform with the FITTED scaler and predict probabilities."""
    return model.predict_proba(scaler.transform(X))[:, 1]


def load_daily_activity(path="results/user_daily_activity.csv"):
    """Load the user x day activity table (built by explore_data.py)."""
    daily = pd.read_csv(path, parse_dates=["date"])
    daily["user"] = daily["user"].astype(str)
    return daily
