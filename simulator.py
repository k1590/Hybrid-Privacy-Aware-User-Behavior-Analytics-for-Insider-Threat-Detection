"""simulator.py

Insider-threat attack simulator. Attacks modify the RAW aggregate features
of a real user (mathematically consistent with each attack category), then
the shared risk engine recomputes ml / global / hybrid risk from the saved
production scaler + models, exactly as inference would.

Note: the simulator operates on aggregated per-user features (the project's
model operates on aggregates), so the "injection" is applied at the raw
aggregate level, not to individual log lines.
"""

import random
import pickle
from datetime import datetime
from pathlib import Path

import pandas as pd

from risk_engine import (
    ENGINE_FEATURES,
    calculate_hybrid_risk,
    classify_risk_level,
    generate_alert,
)
from user_profiles import ProfileStore

MODEL_DIR = Path("results/models")

ATTACK_TYPES = {
    "data_exfiltration": {
        "name": "Data Exfiltration",
        "description": "High volume of email/file transfers (USB copies, "
                       "large external emails)",
        "severity": "High",
        "changes": {
            "email_count": lambda: random.randint(50, 100),
            "total_attachments": lambda: random.randint(10, 50),
            "avg_email_size": lambda: random.uniform(2, 4),
            "ext_email_bytes": lambda: random.randint(8_000_000, 20_000_000),
            "large_email_count": lambda: random.randint(2, 8),
            "file_copies_total": lambda: random.randint(300, 800),
            "after_hours_file_copies": lambda: random.randint(100, 400),
        }
    },
    "privilege_abuse": {
        "name": "Privilege Abuse",
        "description": "Accessing multiple PCs unexpectedly",
        "severity": "High",
        "changes": {
            "unique_pcs": lambda: random.randint(3, 5),
            "multi_pc_flag": 1,
        }
    },
    "after_hours": {
        "name": "After Hours Access",
        "description": "Login activity during off-hours",
        "severity": "Medium",
        "changes": {
            "after_hours_ratio": lambda: random.uniform(2, 4),
            "after_hours": lambda: random.randint(5, 15),
        }
    },
    "brute_force": {
        "name": "Brute Force Attack",
        "description": "Unusual number of login attempts",
        "severity": "Critical",
        "changes": {
            "login_count": lambda: random.randint(30, 50),
            "total_logins": lambda: random.randint(100, 200),
            "high_activity": 1,
            "max_daily_logons": lambda: random.randint(50, 90),
        }
    },
    "malware": {
        "name": "Malware Execution",
        "description": "Suspicious process behavior",
        "severity": "High",
        "changes": {
            "high_activity": 1,
            "email_anomaly": 1,
            "after_hours_ratio": lambda: random.uniform(1, 2),
        }
    },
    "credential_theft": {
        "name": "Credential Theft",
        "description": "Multiple indicators combined",
        "severity": "Critical",
        "changes": {
            "login_count": lambda: random.randint(20, 40),
            "unique_pcs": lambda: random.randint(2, 4),
            "multi_pc_flag": 1,
            "email_count": lambda: random.randint(20, 50),
            "high_activity": 1,
            "usb_connects_total": lambda: random.randint(50, 150),
        }
    }
}

SEVERITY_COLORS = {
    "Low": "#22c55e",
    "Medium": "#f59e0b",
    "High": "#f97316",
    "Critical": "#ef4444"
}

_scaler = None
_rf = None
_iso = None
_profiles = None


def _load_models():
    global _scaler, _rf, _iso
    if _rf is not None:
        return
    with open(MODEL_DIR / "scaler.pkl", "rb") as fh:
        _scaler = pickle.load(fh)
    with open(MODEL_DIR / "rf_model.pkl", "rb") as fh:
        _rf = pickle.load(fh)
    with open(MODEL_DIR / "iso_model.pkl", "rb") as fh:
        _iso = pickle.load(fh)


def _load_profile_store():
    global _profiles
    if _profiles is None:
        _profiles = ProfileStore("data")
        _profiles.load()
    return _profiles


def recompute_risk(df):
    """Recompute engine risk columns for df (all users) after feature
    modifications, using the saved production scaler + models.

    X is built in ENGINE_FEATURES order to match the saved scaler.
    Raises ValueError if any engine feature is missing from df.
    """
    missing = [f for f in ENGINE_FEATURES if f not in df.columns]
    if missing:
        raise ValueError(
            f"Missing engine features for full inference: {missing}. "
            f"Provide a full feature CSV or use the provisional path.")
    X = df[ENGINE_FEATURES]
    _load_models()
    X_s = _scaler.transform(X)
    df["ml_prob"] = _rf.predict_proba(X_s)[:, 1]
    scores = _iso.score_samples(X_s)
    lo, hi = scores.min(), scores.max()
    df["global_anomaly_score"] = (hi - scores) / max(hi - lo, 1e-9)
    df["global_anomaly"] = (df["global_anomaly_score"] > 0.8).astype(int)
    df = calculate_hybrid_risk(df)
    df["final_risk"] = df["hybrid_risk"].apply(classify_risk_level)
    df["alert"] = df["final_risk"].apply(generate_alert)
    df["alert_preserved"] = 0
    return df


def simulate_attack(df, attack_type=None, target_user=None):
    """
    Simulate an insider threat attack on real aggregate features.

    Args:
        df: DataFrame with user data (data/final_features.csv or
            results/final_output.csv)
        attack_type: Type of attack (if None, randomly selected)
        target_user: Specific user ID to attack (if None, randomly selected)

    Returns:
        Modified DataFrame, attack details dict
    """
    if df.empty:
        return df, {
            "type": "error",
            "message": "No data available",
            "timestamp": datetime.now().isoformat(),
            "user": None,
            "changes": {}
        }

    if attack_type is None:
        attack_type = random.choice(list(ATTACK_TYPES.keys()))

    attack_info = ATTACK_TYPES.get(attack_type,
                                   ATTACK_TYPES["data_exfiltration"])

    if target_user is None:
        idx = random.randint(0, len(df) - 1)
    else:
        if "user" in df.columns:
            matching = df[df["user"].astype(str) == str(target_user)]
            if not matching.empty:
                idx = matching.index[0]
            else:
                idx = random.randint(0, len(df) - 1)
        else:
            idx = random.randint(0, len(df) - 1)

    user = str(df.iloc[idx]["user"]) if "user" in df.columns else f"USER_{idx}"

    # Store original values for comparison
    original_values = {}
    feature_cols = [f for f in ENGINE_FEATURES if f in df.columns]
    for col in feature_cols:
        if col in df.columns:
            original_values[col] = df.iloc[idx][col]
    if "user" in df.columns:
        original_values["user"] = df.iloc[idx]["user"]

    # Apply attack changes
    changes = {}
    for col, change_func in attack_info["changes"].items():
        if col in df.columns:
            if callable(change_func):
                new_value = change_func()
            else:
                new_value = change_func
            old_value = df.iloc[idx][col]
            df.loc[df.index[idx], col] = new_value
            changes[col] = {"before": old_value, "after": new_value}

    # Recompute hybrid risk via the shared engine
    old_risk = df.iloc[idx].get("hybrid_risk", None)
    df = recompute_risk(df)
    new_risk = df.iloc[idx]["hybrid_risk"]
    old_final = df.iloc[idx].get("final_risk", None)
    changes["hybrid_risk"] = {
        "before": old_risk, "after": new_risk}
    if old_final is not None:
        changes["final_risk"] = {
            "before": old_final, "after": df.iloc[idx]["final_risk"]}

    attack_details = {
        "type": attack_type,
        "name": attack_info["name"],
        "description": attack_info["description"],
        "severity": attack_info["severity"],
        "timestamp": datetime.now().isoformat(),
        "user": user,
        "changes": changes,
        "message": f"Attack detected: {attack_info['name']} by user {user}"
    }

    return df, attack_details


def get_attack_types_list():
    """Return list of available attack types."""
    return [
        {
            "type": key,
            "name": info["name"],
            "description": info["description"],
            "severity": info["severity"]
        }
        for key, info in ATTACK_TYPES.items()
    ]


def get_severity_color(severity):
    """Return color for severity level."""
    return SEVERITY_COLORS.get(severity, "#64748b")
