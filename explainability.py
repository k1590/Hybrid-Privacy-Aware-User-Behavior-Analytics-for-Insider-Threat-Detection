"""Individual, class-1 SHAP explanations for the production Random Forest.

The global ``results/shap_importances.csv`` is a model-level summary. This
module deliberately computes a local explanation from the selected user's
actual feature row, the saved production scaler, and the saved production
Random Forest. It never reuses global importances as a local explanation.
"""

from pathlib import Path
import pickle

import numpy as np
import pandas as pd
import shap

from risk_engine import ENGINE_FEATURES


FEATURE_LABELS = {
    "after_hours": "After-hours activity",
    "total_logins": "Total logins",
    "after_hours_ratio": "After-hours login ratio",
    "login_count": "Login count",
    "high_activity": "High activity flag",
    "unique_pcs": "Unique PCs",
    "multi_pc_flag": "Multiple-PC flag",
    "email_count": "Email count",
    "email_anomaly": "Email anomaly flag",
    "avg_email_size": "Average email size",
    "total_attachments": "Total attachments",
    "ext_email_count": "External email count",
    "ext_email_bytes": "External email bytes",
    "large_email_count": "Large email count",
    "usb_connects_total": "USB connections",
    "file_copies_total": "File copies",
    "after_hours_file_copies": "After-hours file copies",
    "max_daily_logons": "Max daily logons",
    "max_daily_file_copies": "Max daily file copies",
}


def load_assets(model_dir="results/models"):
    """Load the production scaler and Random Forest used for inference."""
    model_path = Path(model_dir)
    with open(model_path / "scaler.pkl", "rb") as fh:
        scaler = pickle.load(fh)
    with open(model_path / "rf_model.pkl", "rb") as fh:
        model = pickle.load(fh)
    if not hasattr(scaler, "transform"):
        raise ValueError("Loaded scaler does not provide transform()")
    if not hasattr(model, "predict_proba"):
        raise ValueError("Loaded model does not provide predict_proba()")
    return scaler, model


def build_explainer(model):
    """Create a reusable TreeExplainer for the tree model."""
    return shap.TreeExplainer(model)


def _positive_class_index(model):
    classes = list(getattr(model, "classes_", [0, 1]))
    if 1 in classes:
        return classes.index(1)
    return len(classes) - 1


def _expected_value_for_class(expected_value, class_index):
    values = np.asarray(expected_value, dtype=float).reshape(-1)
    if values.size == 0:
        raise ValueError("SHAP explainer returned no expected value")
    if values.size == 1:
        return float(values[0])
    if class_index >= values.size:
        raise ValueError(
            f"SHAP expected value has {values.size} classes; "
            f"requested class {class_index}")
    return float(values[class_index])


def _positive_class_shap(shap_values, class_index, n_features):
    """Extract one positive-class contribution vector from SHAP variants."""
    if hasattr(shap_values, "values"):
        shap_values = shap_values.values

    if isinstance(shap_values, (list, tuple)):
        if len(shap_values) == 0:
            raise ValueError("SHAP returned no values")
        selected = shap_values[class_index] if class_index < len(shap_values) \
            else shap_values[-1]
        values = np.asarray(selected, dtype=float)
    else:
        values = np.asarray(shap_values, dtype=float)
        if values.ndim == 3:
            if class_index >= values.shape[2]:
                raise ValueError(
                    f"SHAP has {values.shape[2]} classes; requested "
                    f"class {class_index}")
            values = values[:, :, class_index]
        elif values.ndim == 2 and values.shape[0] == n_features \
                and values.shape[1] > class_index \
                and values.shape[1] != n_features:
            values = values[:, class_index].reshape(1, -1)
        elif values.ndim == 1:
            values = values.reshape(1, -1)

    if values.ndim != 2:
        raise ValueError(f"Unsupported SHAP shape: {values.shape}")
    if values.shape[0] != 1:
        values = values[:1]
    if values.shape[1] != n_features:
        raise ValueError(
            f"SHAP shape {values.shape} does not match {n_features} features")
    return values[0]


def _feature_order(scaler, model, features):
    """Resolve and validate the scaler/model feature ordering."""
    candidates = []
    for obj in (scaler, model):
        names = getattr(obj, "feature_names_in_", None)
        if names is not None:
            candidates.append([str(name) for name in names])
    if candidates:
        order = candidates[0]
        if any(order != candidate for candidate in candidates[1:]):
            raise ValueError("Scaler and model feature orders disagree")
    else:
        order = list(features)

    if set(order) != set(features):
        missing = sorted(set(features) - set(order))
        extra = sorted(set(order) - set(features))
        raise ValueError(
            f"Feature contract mismatch; missing={missing}, extra={extra}")
    n_expected = getattr(model, "n_features_in_", None)
    if n_expected is not None and int(n_expected) != len(order):
        raise ValueError(
            f"Model expects {n_expected} features, got {len(order)}")
    return order


def _row_values(row, features):
    if isinstance(row, pd.DataFrame):
        if len(row) != 1:
            raise ValueError("Individual explanation requires exactly one row")
        row = row.iloc[0]
    if isinstance(row, pd.Series):
        source = row.to_dict()
    elif isinstance(row, dict):
        source = row
    else:
        raise ValueError("row must be a pandas Series, one-row DataFrame, "
                         "or dict")

    missing = [feature for feature in features if feature not in source]
    if missing:
        raise ValueError(f"Selected row is missing features: {missing}")
    values = {}
    for feature in features:
        try:
            value = float(source[feature])
        except (TypeError, ValueError):
            raise ValueError(
                f"Feature '{feature}' is not numeric: {source[feature]!r}")
        if not np.isfinite(value):
            raise ValueError(f"Feature '{feature}' is not finite")
        values[feature] = value
    return values


def explain_individual(model, scaler, row, features=None, explainer=None,
                       top_k=8, min_abs_shap=1e-3):
    """Compute a local class-1 SHAP explanation for one selected user.

    The result deliberately includes the actual feature values, signed SHAP
    contributions, expected/base value, and prediction. A mismatch between
    SHAP additivity and the model prediction raises ValueError rather than
    displaying an explanation whose units/class may be wrong.
    """
    features = list(features or ENGINE_FEATURES)
    feature_order = _feature_order(scaler, model, features)
    values = _row_values(row, feature_order)
    X = pd.DataFrame([[values[feature] for feature in feature_order]],
                     columns=feature_order)
    X_scaled = scaler.transform(X)

    class_index = _positive_class_index(model)
    probabilities = model.predict_proba(X_scaled)
    prediction = float(probabilities[0, class_index])

    explainer = explainer or build_explainer(model)
    shap_values = explainer.shap_values(X_scaled)
    contributions = _positive_class_shap(
        shap_values, class_index, len(feature_order))
    base_value = _expected_value_for_class(
        explainer.expected_value, class_index)
    reconstructed = base_value + float(np.sum(contributions))

    units = "unknown"
    tolerance = max(1e-4, abs(prediction) * 1e-4)
    if np.isfinite(prediction) and abs(reconstructed - prediction) <= tolerance:
        units = "probability"
    elif 0.0 < prediction < 1.0:
        log_odds = float(np.log(prediction / (1.0 - prediction)))
        if abs(reconstructed - log_odds) <= max(1e-4, abs(log_odds) * 1e-4):
            units = "log_odds"
    if units == "unknown":
        raise ValueError(
            "SHAP additivity check failed: reconstructed="
            f"{reconstructed:.6f}, prediction={prediction:.6f}. "
            "Refusing to display a potentially misaligned explanation.")

    frame = pd.DataFrame({
        "feature": feature_order,
        "label": [FEATURE_LABELS.get(feature, feature)
                  for feature in feature_order],
        "value": [values[feature] for feature in feature_order],
        "shap": contributions,
        "abs_shap": np.abs(contributions),
    })
    frame["direction"] = np.where(
        frame["shap"] >= 0, "increases model risk", "decreases model risk")
    frame = frame.sort_values("abs_shap", ascending=False).reset_index(drop=True)
    material = frame[frame["abs_shap"] >= float(min_abs_shap)].copy()
    top = material.head(int(top_k)).copy()

    return {
        "user": row.get("user") if isinstance(row, dict) else (
            row.get("user") if isinstance(row, pd.Series) else None),
        "class_index": class_index,
        "features": feature_order,
        "feature_values": values,
        "contributions": frame,
        "top_contributions": top,
        "top_positive": frame[frame["shap"] > 0].head(int(top_k)).copy(),
        "top_negative": frame[frame["shap"] < 0].head(int(top_k)).copy(),
        "base_value": base_value,
        "prediction": prediction,
        "reconstructed": reconstructed,
        "units": units,
        "has_material_contributions": not top.empty,
        "min_abs_shap": float(min_abs_shap),
    }
