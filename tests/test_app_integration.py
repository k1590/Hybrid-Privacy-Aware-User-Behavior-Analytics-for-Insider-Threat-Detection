import sys
import unittest
from pathlib import Path

import pandas as pd
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from risk_engine import generate_alert  # noqa: E402


class AppIntegrationTests(unittest.TestCase):
    def test_dashboard_renders_without_exception_after_login(self):
        at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=120)
        at.session_state["logged_in"] = True
        at.session_state["login_error"] = None
        at.session_state["_disable_autorefresh"] = True
        at.run()
        self.assertFalse(at.exception, at.exception)
        self.assertTrue(at.session_state["logged_in"])
        self.assertGreaterEqual(len(at.selectbox), 1)
        self.assertGreaterEqual(len(at.tabs), 5)

        ranked_headings = [
            item.value for item in at.markdown
            if "All Users Ranked" in str(item.value)]
        self.assertEqual(len(ranked_headings), 1)
        ranked_tables = [
            item.value for item in at.markdown
            if "max-height:620px" in str(item.value)]
        self.assertEqual(len(ranked_tables), 1)
        self.assertEqual(ranked_tables[0].count("soc-table-wrapper"), 1)

        dashboard = at.session_state["df"]
        source = pd.read_csv(ROOT / "results/final_output.csv")
        merged = dashboard.merge(
            source, on="user", suffixes=("_dash", "_src"), how="left")
        for column in ["ml_prob", "global_anomaly_score"]:
            self.assertTrue(
                (merged[f"{column}_dash"] - merged[f"{column}_src"]).abs()
                .max() < 1e-12,
                column,
            )
        self.assertIn("profile_adjusted", dashboard.columns)
        self.assertIn("alert_preserved", dashboard.columns)
        self.assertIn("historical_alert", dashboard.columns)
        expected_alerts = dashboard["final_risk"].apply(generate_alert)
        self.assertTrue((dashboard["alert"] == expected_alerts).all())
        adjusted = dashboard["profile_adjusted"].fillna(0).astype(int) == 1
        profile_diff = (
            dashboard["profile_anomaly"]
            - merged["profile_anomaly_src"]
        ).abs() > 1e-12
        self.assertFalse((profile_diff & ~adjusted).any())


if __name__ == "__main__":
    unittest.main()
