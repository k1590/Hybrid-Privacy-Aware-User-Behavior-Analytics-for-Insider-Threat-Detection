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

PROFILE_TIMING_FEATURE = "after_hours_logons"
PROFILE_FLAG_SCORE = 1.0 / 3.0
_SHIFT_ADJUSTMENT_COLUMNS = [
    "user", "shift_configured", "shift_type", "shift_start", "shift_end",
    "shift_window", "shift_recent_logons", "shift_off_shift_logons",
    "shift_anomaly", "shift_anomaly_available", "profile_anomaly_base",
    "profile_anomaly", "profile_anomaly_flag", "profile_confidence",
    "profile_adjusted",
]

MODEL_DIR = "results/models"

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


def calculate_shift_aware_profile_anomaly(
        daily, profiles, logon_events, feature_cols=None, threshold=2.0,
        recent_days=DRIFT_RECENT_DAYS, end=None):
    """Compute shift-aware profile anomalies for configured users.

    The generic after-hours feature is removed from the profile baseline when
    a shift is configured. Timing is then evaluated with the user's actual
    authorized shift, and combined with the user's non-timing temporal
    anomaly using max() so unrelated profile deviations are never suppressed.

    Returns one row per configured user. `profile_adjusted` is 1 only when
    both a non-timing baseline and recent logon timing evidence exist.
    """
    default_features = ["logons", "after_hours_logons", "unique_pcs",
                        "usb_connects", "file_copies", "emails", "email_bytes"]
    base_features = [f for f in (feature_cols or default_features)
                     if f != PROFILE_TIMING_FEATURE]
    configured = [
        profile for profile in profiles.values()
        if getattr(profile, "has_configured_shift", lambda: False)()
    ]
    if not configured:
        return pd.DataFrame(columns=_SHIFT_ADJUSTMENT_COLUMNS)

    daily_groups = {}
    if daily is not None and not daily.empty and "user" in daily.columns:
        daily = daily.copy()
        daily["user"] = daily["user"].astype(str)
        daily_groups = {uid: group for uid, group in daily.groupby("user")}

    event_groups = {}
    end_ts = None
    if logon_events is not None and not logon_events.empty:
        events = logon_events.copy()
        if "activity" in events.columns:
            events = events[events["activity"].astype(str) == "Logon"]
        if "user" in events.columns and "date" in events.columns and not events.empty:
            events["user"] = events["user"].astype(str)
            events["date"] = pd.to_datetime(events["date"], errors="coerce")
            events = events.dropna(subset=["date"])
            if not events.empty:
                end_ts = pd.Timestamp(end) if end is not None else events["date"].max()
                events = events[
                    (events["date"] > end_ts - pd.Timedelta(days=recent_days))
                    & (events["date"] <= end_ts)
                ]
                event_groups = {uid: group for uid, group in events.groupby("user")}

    rows = []
    for profile in configured:
        uid = str(profile.user_id)
        window = profile.get_shift_window()
        row = {
            "user": uid,
            "shift_configured": 1,
            "shift_type": getattr(profile, "shift_type", "unconfigured"),
            "shift_start": getattr(profile, "shift_start", None),
            "shift_end": getattr(profile, "shift_end", None),
            "shift_window": (f"{window[0].strftime('%H:%M')}-"
                             f"{window[1].strftime('%H:%M')}") if window else None,
            "shift_recent_logons": 0,
            "shift_off_shift_logons": 0,
            "shift_anomaly": np.nan,
            "shift_anomaly_available": 0,
            "profile_anomaly_base": np.nan,
            "profile_anomaly": np.nan,
            "profile_anomaly_flag": 0,
            "profile_confidence": np.nan,
            "profile_adjusted": 0,
        }

        group = daily_groups.get(uid)
        if group is not None and not group.empty and profile.baseline_features:
            group = group.sort_values("date")
            user_end = group["date"].max()
            recent = group[group["date"] > user_end - pd.Timedelta(days=recent_days)]
            if not recent.empty:
                zs, usable = [], 0
                for col in base_features:
                    if col not in profile.baseline_features or col not in recent.columns:
                        continue
                    bf = profile.baseline_features[col]
                    if bf.get("std", 0.0) <= 1e-9:
                        continue
                    usable += 1
                    z = abs((recent[col].astype(float).mean() - bf["mean"])
                             / bf["std"])
                    zs.append(z)
                if zs:
                    row["profile_anomaly_base"] = min(
                        max(zs) / (threshold * 3), 1.0)
                    row["profile_confidence"] = min(
                        usable / max(len(base_features), 1), 1.0)

        events = event_groups.get(uid)
        if window is not None and events is not None and not events.empty:
            recent_count = int(len(events))
            off_count = int(sum(not profile.is_within_shift(ts)
                                for ts in events["date"]))
            row["shift_recent_logons"] = recent_count
            row["shift_off_shift_logons"] = off_count
            row["shift_anomaly"] = off_count / recent_count
            row["shift_anomaly_available"] = 1

        base_available = not pd.isna(row["profile_anomaly_base"])
        shift_available = bool(row["shift_anomaly_available"])
        if base_available and shift_available:
            combined = max(float(row["profile_anomaly_base"]),
                           float(row["shift_anomaly"]))
            row["profile_anomaly"] = combined
            row["profile_anomaly_flag"] = int(combined >= PROFILE_FLAG_SCORE)
            row["profile_adjusted"] = 1
        rows.append(row)

    return pd.DataFrame(rows, columns=_SHIFT_ADJUSTMENT_COLUMNS)


def recalculate_hybrid_and_alert(df):
    """Recalculate hybrid/final risk and alert without touching ML/global."""
    df = calculate_hybrid_risk(df)
    df["alert"] = df["final_risk"].apply(generate_alert)
    return df


_ALERT_RANK = {"Normal": 0, "Suspicious": 1, "HIGH RISK": 2}


def _known_alert(value):
    """Return a known alert label, or None for missing/invalid values."""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    text = str(value)
    return text if text in _ALERT_RANK else None


def reconcile_alerts_with_history(df, previous_alerts=None):
    """Keep the current alert current and retain higher prior alerts.

    ``alert`` is always regenerated from the latest ``final_risk``.
    ``historical_alert`` keeps the highest known alert seen for the row so
    an earlier HIGH RISK can be audited without overriding the current label.
    ``alert_preserved`` is 1 only while that historical label is higher than
    the current alert.
    """
    df = df.copy()
    if df.empty:
        if "alert" not in df.columns:
            df["alert"] = pd.Series(dtype=object)
        if "historical_alert" not in df.columns:
            df["historical_alert"] = pd.Series(dtype=object)
        if "alert_preserved" not in df.columns:
            df["alert_preserved"] = pd.Series(dtype=int)
        return df

    if "final_risk" in df.columns:
        current = df["final_risk"].apply(generate_alert)
    elif "alert" in df.columns:
        current = df["alert"].fillna("Normal").astype(str)
    else:
        current = pd.Series("Normal", index=df.index, dtype=object)
    current = current.fillna("Normal").astype(str)

    if "historical_alert" in df.columns:
        historical = df["historical_alert"].fillna("").astype(str)
    else:
        historical = pd.Series("", index=df.index, dtype=object)

    if previous_alerts is None:
        previous = pd.Series("", index=df.index, dtype=object)
    else:
        previous = pd.Series(previous_alerts)
        if not previous.index.equals(df.index):
            previous = previous.reindex(df.index)
        previous = previous.fillna("").astype(str)

    labels = []
    for idx in df.index:
        candidates = [current.at[idx], historical.at[idx], previous.at[idx]]
        known = [label for label in (_known_alert(v) for v in candidates)
                 if label is not None]
        labels.append(
            max(known, key=lambda label: _ALERT_RANK[label])
            if known else "Normal")

    df["alert"] = current
    df["historical_alert"] = pd.Series(labels, index=df.index, dtype=object)
    current_rank = df["alert"].map(_ALERT_RANK).fillna(0).astype(int)
    history_rank = df["historical_alert"].map(_ALERT_RANK).fillna(0).astype(int)
    df["alert_preserved"] = (history_rank > current_rank).astype(int)
    return df


def apply_profile_adjustments(df, adjustments):
    """Apply shift-aware profile rows and recalculate hybrid risk.

    ml_prob and global_anomaly_score are never modified here. Only the
    profile component is replaced, and only for rows where profile_adjusted
    is 1.
    """
    df = df.copy()
    if "profile_adjusted" not in df.columns:
        df["profile_adjusted"] = 0

    for col in _SHIFT_ADJUSTMENT_COLUMNS:
        if col in ("user", "profile_anomaly", "profile_anomaly_flag",
                   "profile_confidence"):
            continue
        if col in df.columns:
            if col in ("shift_configured", "shift_anomaly_available",
                       "profile_adjusted"):
                df[col] = 0
            else:
                df[col] = np.nan
    df["profile_adjusted"] = 0

    if adjustments is None or adjustments.empty:
        return recalculate_hybrid_and_alert(df)

    users = df["user"].astype(str) if "user" in df.columns else None
    for _, adj in adjustments.iterrows():
        if users is None:
            break
        mask = users == str(adj["user"])
        if not mask.any():
            continue
        for col in _SHIFT_ADJUSTMENT_COLUMNS:
            if col in ("user", "profile_anomaly", "profile_anomaly_flag",
                       "profile_confidence") or col not in df.columns:
                continue
            df.loc[mask, col] = adj[col]
        if int(adj.get("profile_adjusted", 0)) == 1:
            df.loc[mask, "profile_anomaly"] = float(adj["profile_anomaly"])
            df.loc[mask, "profile_anomaly_flag"] = int(
                adj["profile_anomaly_flag"])
            df.loc[mask, "profile_adjusted"] = 1

    return recalculate_hybrid_and_alert(df)


def restore_profile_adjustments(df, generic_anomalies):
    """Restore previously adjusted users to their generic profile anomaly.

    Used before reapplying shifts so a cleared/disabled shift cannot leave a
    stale shift-adjusted profile score behind.
    """
    df = df.copy()
    if "profile_adjusted" not in df.columns:
        return df
    adjusted_mask = df["profile_adjusted"].fillna(0).astype(int) == 1
    if not adjusted_mask.any():
        return df
    if generic_anomalies is None or generic_anomalies.empty:
        return df

    generic = generic_anomalies.copy()
    generic["user"] = generic["user"].astype(str)
    lookup = generic.set_index("user")
    for idx in df.index[adjusted_mask]:
        uid = str(df.at[idx, "user"])
        if uid not in lookup.index:
            continue
        row = lookup.loc[uid]
        df.at[idx, "profile_anomaly"] = row["profile_anomaly"]
        df.at[idx, "profile_anomaly_flag"] = int(
            row.get("profile_anomaly_flag", 0))
        if "profile_confidence" in df.columns:
            df.at[idx, "profile_confidence"] = row.get(
                "profile_confidence", df.at[idx, "profile_confidence"])
        df.at[idx, "profile_adjusted"] = 0
        for col in ("shift_configured", "shift_type", "shift_start",
                    "shift_end", "shift_window", "shift_recent_logons",
                    "shift_off_shift_logons", "shift_anomaly",
                    "shift_anomaly_available", "profile_anomaly_base"):
            if col in df.columns:
                df.at[idx, col] = np.nan
    return recalculate_hybrid_and_alert(df)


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
