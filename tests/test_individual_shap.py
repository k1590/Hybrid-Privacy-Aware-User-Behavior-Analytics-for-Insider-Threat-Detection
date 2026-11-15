import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from explainability import (  # noqa: E402
    _positive_class_shap,
    build_explainer,
    explain_individual,
    load_assets,
)
from risk_engine import ENGINE_FEATURES  # noqa: E402


class IndividualShapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scaler, cls.model = load_assets(ROOT / "results/models")
        cls.explainer = build_explainer(cls.model)
        cls.data = pd.read_csv(ROOT / "results/final_output.csv")
        cls.high = cls.data[cls.data["user"].astype(str) == "HDS0367"].iloc[0]
        cls.low = cls.data[cls.data["user"].astype(str) == "AAE0190"].iloc[0]

    def explain(self, row):
        return explain_individual(
            self.model, self.scaler, row, explainer=self.explainer)

    def test_class_1_additivity_and_actual_row_values(self):
        high = self.explain(self.high)
        low = self.explain(self.low)
        self.assertEqual(high["class_index"], 1)
        self.assertEqual(high["units"], "probability")
        self.assertAlmostEqual(
            high["reconstructed"], high["prediction"], places=5)
        self.assertAlmostEqual(
            low["reconstructed"], low["prediction"], places=5)
        for feature in ENGINE_FEATURES:
            self.assertAlmostEqual(
                high["feature_values"][feature],
                float(self.high[feature]),
                places=8,
            )

    def test_local_explanations_are_not_reused_across_users(self):
        high = self.explain(self.high)
        low = self.explain(self.low)
        self.assertEqual(high["user"], "HDS0367")
        self.assertEqual(low["user"], "AAE0190")
        high_values = high["contributions"].set_index("feature")["shap"]
        low_values = low["contributions"].set_index("feature")["shap"]
        self.assertFalse(np.allclose(
            high_values.loc[ENGINE_FEATURES].to_numpy(),
            low_values.loc[ENGINE_FEATURES].to_numpy(),
        ))
        self.assertGreater(
            float(high["top_contributions"].iloc[0]["shap"]), 0.0)
        self.assertLess(
            float(low["top_contributions"].iloc[0]["shap"]), 0.0)
        self.assertGreater(high["prediction"], low["prediction"])

    def test_feature_order_matches_model_contract(self):
        result = self.explain(self.high)
        expected = list(getattr(
            self.scaler, "feature_names_in_", ENGINE_FEATURES))
        self.assertEqual(result["features"], expected)
        self.assertEqual(len(result["contributions"]), len(ENGINE_FEATURES))
        self.assertEqual(
            set(result["contributions"]["feature"]),
            set(ENGINE_FEATURES),
        )

    def test_positive_class_extraction_for_list_and_3d_shapes(self):
        array = np.zeros((1, 3, 2), dtype=float)
        array[0, :, 0] = [1.0, 2.0, 3.0]
        array[0, :, 1] = [4.0, 5.0, 6.0]
        selected = _positive_class_shap(array, class_index=1, n_features=3)
        self.assertEqual(selected.tolist(), [4.0, 5.0, 6.0])

        list_values = [array[:, :, 0], array[:, :, 1]]
        selected_list = _positive_class_shap(
            list_values, class_index=1, n_features=3)
        self.assertEqual(selected_list.tolist(), [4.0, 5.0, 6.0])

    def test_missing_or_invalid_feature_fails_honestly(self):
        broken = self.high.copy()
        broken["unique_pcs"] = np.nan
        with self.assertRaises(ValueError):
            self.explain(broken)

        incomplete = {feature: self.high[feature]
                      for feature in ENGINE_FEATURES if feature != "email_count"}
        with self.assertRaises(ValueError):
            explain_individual(
                self.model, self.scaler, incomplete,
                explainer=self.explainer)
        self.assertFalse(hasattr(self, "fabricated_reason"))


if __name__ == "__main__":
    unittest.main()
