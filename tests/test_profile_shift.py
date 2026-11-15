import json
import sys
import tempfile
import unittest
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from risk_engine import (  # noqa: E402
    ENGINE_FEATURES,
    apply_profile_adjustments,
    calculate_profile_anomaly,
    calculate_shift_aware_profile_anomaly,
    reconcile_alerts_with_history,
    restore_profile_adjustments,
)
from simulator import recompute_risk  # noqa: E402
from user_profiles import (  # noqa: E402
    ProfileStore,
    UserProfile,
    build_login_patterns,
    build_temporal_profiles,
)


def build_case():
    end = pd.Timestamp("2011-05-17")
    dates = pd.date_range(end - pd.Timedelta(days=36), end, freq="D")
    rows = []
    for index, date in enumerate(dates):
        historical = date <= end - pd.Timedelta(days=7)
        rows.append({
            "user": "U1",
            "date": date,
            "logons": (5 + index % 3) if historical else 5.5,
            "after_hours_logons": (1 + index % 2) if historical else 5,
            "unique_pcs": (2 + index % 2) if historical else 2,
            "usb_connects": (1 + index % 2) if historical else 1,
            "file_copies": (2 + index % 2) if historical else 2,
            "emails": (3 + index % 2) if historical else 3,
            "email_bytes": (1000 + (index % 2) * 100) if historical else 1000,
        })
    daily = pd.DataFrame(rows)
    historical = daily[daily["date"] <= end - pd.Timedelta(days=7)]
    profile = UserProfile("U1")
    profile.data_points = len(historical)
    for feature in ["logons", "after_hours_logons", "unique_pcs",
                    "usb_connects", "file_copies", "emails", "email_bytes"]:
        values = historical[feature].astype(float)
        profile.baseline_features[feature] = {
            "mean": float(values.mean()),
            "std": float(max(values.std(), 0.001)),
            "count": len(values),
        }
    return daily, profile, end


def event_frame(end, hour, minute=0, count=1):
    return pd.DataFrame({
        "user": ["U1"] * count,
        "date": [pd.Timestamp(end).replace(hour=hour, minute=minute)] * count,
    })


class ShiftProfileTests(unittest.TestCase):
    def test_shift_validation_and_cross_midnight(self):
        profile = UserProfile("U1")
        profile.set_shift("night", "22:00", "06:00")
        self.assertTrue(profile.is_within_shift("2011-05-17 23:30:00"))
        self.assertTrue(profile.is_within_shift("2011-05-17 05:59:00"))
        self.assertFalse(profile.is_within_shift("2011-05-17 10:00:00"))
        self.assertTrue(profile.has_configured_shift())

        with self.assertRaises(ValueError):
            profile.set_shift("custom", "06:00", "06:00")
        with self.assertRaises(ValueError):
            profile.set_shift("custom", "25:00", "06:00")
        with self.assertRaises(ValueError):
            profile.set_shift("custom", "06:00", None)

        profile.clear_shift()
        self.assertFalse(profile.has_configured_shift())

    def test_persistence_and_legacy_loading(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(tmp)
            profile = store.get("U1")
            profile.data_points = 12
            profile.baseline_features = {
                "logons": {"mean": 5.0, "std": 1.0, "count": 12}
            }
            profile.set_shift("custom", "21:30", "05:30")
            store.save()

            loaded = ProfileStore(tmp)
            loaded.load()
            stored = loaded.get("U1")
            self.assertEqual(stored.shift_type, "custom")
            self.assertEqual(stored.shift_start, "21:30")
            self.assertEqual(stored.shift_end, "05:30")
            self.assertTrue(stored.has_configured_shift())

            csv = pd.read_csv(Path(tmp) / "user_profiles.csv")
            self.assertIn("shift_type", csv.columns)
            self.assertIn("profile_status", csv.columns)

    def test_legacy_and_malformed_shift_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "user_profiles.json"
            path.write_text(json.dumps({
                "U1": {"user_id": "U1", "baseline_features": {},
                       "data_points": 10},
                "U2": {"user_id": "U2", "baseline_features": {},
                       "data_points": 10, "shift_type": "night",
                       "shift_start": "bad", "shift_end": "06:00"},
            }), encoding="utf-8")
            store = ProfileStore(tmp)
            store.load()
            self.assertFalse(store.get("U1").has_configured_shift())
            self.assertFalse(store.get("U2").has_configured_shift())

    def test_login_patterns_preserve_shift(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(tmp)
            profile = store.get("U1")
            profile.set_shift("day", "06:00", "14:00")
            logon = pd.DataFrame({
                "user": ["U1", "U1", "U1", "U2"],
                "date": pd.to_datetime([
                    "2011-05-01 08:00", "2011-05-01 08:30",
                    "2011-05-01 23:30", "2011-05-01 09:00",
                ]),
                "pc": ["PC1", "PC1", "PC2", "PC3"],
                "activity": ["Logon"] * 4,
            })
            build_login_patterns(logon, store, save=False)
            self.assertEqual(profile.typical_hours[0], 8)
            self.assertEqual(profile.typical_pcs[0], "PC1")
            self.assertEqual(profile.shift_type, "day")

    def test_temporal_rebuild_preserves_shift(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ProfileStore(tmp)
            profile = store.get("U1")
            profile.set_shift("night", "22:00", "06:00")
            daily, _, _ = build_case()
            build_temporal_profiles(daily, store=store)
            self.assertEqual(store.get("U1").shift_type, "night")

    def test_shift_changes_timing_component(self):
        daily, profile, end = build_case()
        profile.set_shift("day", "06:00", "14:00")
        off_events = event_frame(end, 23, 30, count=2)
        on_events = event_frame(end, 10, 0, count=2)

        off = calculate_shift_aware_profile_anomaly(
            daily, {"U1": profile}, off_events)
        on = calculate_shift_aware_profile_anomaly(
            daily, {"U1": profile}, on_events)

        self.assertEqual(int(off.iloc[0]["shift_off_shift_logons"]), 2)
        self.assertAlmostEqual(float(off.iloc[0]["shift_anomaly"]), 1.0)
        self.assertEqual(float(on.iloc[0]["shift_anomaly"]), 0.0)
        self.assertEqual(int(off.iloc[0]["profile_adjusted"]), 1)
        self.assertGreater(
            float(off.iloc[0]["profile_anomaly"]),
            float(on.iloc[0]["profile_anomaly"]),
        )

    def test_shift_update_only_changes_profile_component(self):
        daily, profile, end = build_case()
        profile.set_shift("day", "06:00", "14:00")
        adjustments = calculate_shift_aware_profile_anomaly(
            daily, {"U1": profile}, event_frame(end, 23, 30))
        original = pd.DataFrame({
            "user": ["U1"],
            "ml_prob": [0.2],
            "global_anomaly_score": [0.4],
            "profile_anomaly": [0.1],
            "profile_anomaly_flag": [0],
        })
        updated = apply_profile_adjustments(original, adjustments)
        self.assertAlmostEqual(float(updated.iloc[0]["ml_prob"]), 0.2)
        self.assertAlmostEqual(
            float(updated.iloc[0]["global_anomaly_score"]), 0.4)
        self.assertAlmostEqual(float(updated.iloc[0]["profile_anomaly"]), 1.0)
        self.assertAlmostEqual(float(updated.iloc[0]["hybrid_risk"]), 0.9)
        self.assertEqual(int(updated.iloc[0]["final_risk"]), 1)

    def test_non_timing_anomaly_is_retained(self):
        daily, profile, end = build_case()
        recent = daily["date"] > end - pd.Timedelta(days=7)
        daily.loc[recent, "logons"] = 20
        profile.set_shift("night", "22:00", "06:00")
        adjustments = calculate_shift_aware_profile_anomaly(
            daily, {"U1": profile}, event_frame(end, 23, 30))
        self.assertEqual(int(adjustments.iloc[0]["profile_adjusted"]), 1)
        self.assertGreater(
            float(adjustments.iloc[0]["profile_anomaly_base"]), 0.5)
        self.assertGreaterEqual(
            float(adjustments.iloc[0]["profile_anomaly"]),
            float(adjustments.iloc[0]["profile_anomaly_base"]),
        )

    def test_missing_logons_leave_profile_unchanged(self):
        daily, profile, _ = build_case()
        profile.set_shift("day", "06:00", "14:00")
        adjustments = calculate_shift_aware_profile_anomaly(
            daily, {"U1": profile}, pd.DataFrame(columns=["user", "date"]))
        self.assertEqual(int(adjustments.iloc[0]["profile_adjusted"]), 0)
        original = pd.DataFrame({
            "user": ["U1"],
            "ml_prob": [0.2],
            "global_anomaly_score": [0.4],
            "profile_anomaly": [0.55],
            "profile_anomaly_flag": [1],
        })
        updated = apply_profile_adjustments(original, adjustments)
        self.assertAlmostEqual(float(updated.iloc[0]["profile_anomaly"]), 0.55)
        self.assertEqual(int(updated.iloc[0]["profile_anomaly_flag"]), 1)

    def test_restore_uses_generic_profile_score(self):
        daily, profile, end = build_case()
        profile.set_shift("day", "06:00", "14:00")
        adjustments = calculate_shift_aware_profile_anomaly(
            daily, {"U1": profile}, event_frame(end, 23, 30))
        updated = apply_profile_adjustments(pd.DataFrame({
            "user": ["U1"],
            "ml_prob": [0.2],
            "global_anomaly_score": [0.4],
            "profile_anomaly": [0.1],
            "profile_anomaly_flag": [0],
        }), adjustments)
        self.assertEqual(int(updated.iloc[0]["profile_adjusted"]), 1)

        generic = calculate_profile_anomaly(daily, {"U1": profile})
        restored = restore_profile_adjustments(updated, generic)
        self.assertEqual(int(restored.iloc[0]["profile_adjusted"]), 0)
        self.assertAlmostEqual(
            float(restored.iloc[0]["profile_anomaly"]),
            float(generic.iloc[0]["profile_anomaly"]),
        )
        self.assertAlmostEqual(float(restored.iloc[0]["ml_prob"]), 0.2)
        self.assertAlmostEqual(
            float(restored.iloc[0]["global_anomaly_score"]), 0.4)

    def test_alert_reflects_current_risk_and_preserves_history(self):
        updated = pd.DataFrame({
            "user": ["U1", "U2", "U3", "U4"],
            "final_risk": [0, 2, 2, 1],
            "alert": ["HIGH RISK", "HIGH RISK", "HIGH RISK", "Normal"],
        })
        previous = pd.Series(["HIGH RISK", "Normal", "HIGH RISK", "Normal"])
        result = reconcile_alerts_with_history(updated, previous)

        self.assertEqual(result.iloc[0]["alert"], "Normal")
        self.assertEqual(result.iloc[0]["historical_alert"], "HIGH RISK")
        self.assertEqual(int(result.iloc[0]["alert_preserved"]), 1)

        self.assertEqual(result.iloc[1]["alert"], "HIGH RISK")
        self.assertEqual(result.iloc[1]["historical_alert"], "HIGH RISK")
        self.assertEqual(int(result.iloc[1]["alert_preserved"]), 0)

        self.assertEqual(result.iloc[2]["alert"], "HIGH RISK")
        self.assertEqual(result.iloc[2]["historical_alert"], "HIGH RISK")
        self.assertEqual(int(result.iloc[2]["alert_preserved"]), 0)

        self.assertEqual(result.iloc[3]["alert"], "Suspicious")
        self.assertEqual(result.iloc[3]["historical_alert"], "Suspicious")
        self.assertEqual(int(result.iloc[3]["alert_preserved"]), 0)

    def test_historical_alert_survives_later_refreshes(self):
        first = pd.DataFrame({
            "user": ["U1"],
            "final_risk": [0],
            "alert": ["HIGH RISK"],
        })
        first_result = reconcile_alerts_with_history(
            first, pd.Series(["HIGH RISK"]))
        self.assertEqual(first_result.iloc[0]["alert"], "Normal")
        self.assertEqual(first_result.iloc[0]["historical_alert"], "HIGH RISK")

        second = first_result.copy()
        second["final_risk"] = 0
        second_result = reconcile_alerts_with_history(
            second, second["alert"])
        self.assertEqual(second_result.iloc[0]["alert"], "Normal")
        self.assertEqual(
            second_result.iloc[0]["historical_alert"], "HIGH RISK")
        self.assertEqual(int(second_result.iloc[0]["alert_preserved"]), 1)

    def test_attack_recompute_keeps_adjusted_profile(self):
        source = pd.read_csv(ROOT / "results/final_output.csv")
        frame = source[source["user"].astype(str) == "JAV0361"].iloc[[0]].copy()
        frame["profile_anomaly"] = 0.8
        frame["profile_anomaly_flag"] = 1
        frame["profile_adjusted"] = 1
        frame["alert_preserved"] = 1
        result = recompute_risk(frame)
        self.assertAlmostEqual(float(result.iloc[0]["profile_anomaly"]), 0.8)
        self.assertEqual(int(result.iloc[0]["profile_anomaly_flag"]), 1)
        self.assertEqual(int(result.iloc[0]["profile_adjusted"]), 1)
        self.assertEqual(int(result.iloc[0]["alert_preserved"]), 0)
        self.assertTrue(all(feature in result.columns
                            for feature in ENGINE_FEATURES))


if __name__ == "__main__":
    unittest.main()
