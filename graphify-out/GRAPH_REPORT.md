# Graph Report - major project  (2026-11-16)

## Corpus Check
- 17 files · ~165,388 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 299 nodes · 472 edges · 59 communities detected
- Extraction: 67% EXTRACTED · 33% INFERRED · 0% AMBIGUOUS · INFERRED: 155 edges (avg confidence: 0.74)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- [[_COMMUNITY_Community 0|Community 0]]
- [[_COMMUNITY_Community 1|Community 1]]
- [[_COMMUNITY_Community 2|Community 2]]
- [[_COMMUNITY_Community 3|Community 3]]
- [[_COMMUNITY_Community 4|Community 4]]
- [[_COMMUNITY_Community 5|Community 5]]
- [[_COMMUNITY_Community 6|Community 6]]
- [[_COMMUNITY_Community 7|Community 7]]
- [[_COMMUNITY_Community 8|Community 8]]
- [[_COMMUNITY_Community 9|Community 9]]
- [[_COMMUNITY_Community 10|Community 10]]
- [[_COMMUNITY_Community 11|Community 11]]
- [[_COMMUNITY_Community 13|Community 13]]
- [[_COMMUNITY_Community 15|Community 15]]
- [[_COMMUNITY_Community 16|Community 16]]
- [[_COMMUNITY_Community 17|Community 17]]
- [[_COMMUNITY_Community 18|Community 18]]
- [[_COMMUNITY_Community 19|Community 19]]
- [[_COMMUNITY_Community 20|Community 20]]
- [[_COMMUNITY_Community 21|Community 21]]
- [[_COMMUNITY_Community 22|Community 22]]
- [[_COMMUNITY_Community 23|Community 23]]
- [[_COMMUNITY_Community 24|Community 24]]
- [[_COMMUNITY_Community 25|Community 25]]
- [[_COMMUNITY_Community 26|Community 26]]
- [[_COMMUNITY_Community 27|Community 27]]
- [[_COMMUNITY_Community 28|Community 28]]
- [[_COMMUNITY_Community 29|Community 29]]
- [[_COMMUNITY_Community 30|Community 30]]
- [[_COMMUNITY_Community 31|Community 31]]
- [[_COMMUNITY_Community 32|Community 32]]
- [[_COMMUNITY_Community 33|Community 33]]
- [[_COMMUNITY_Community 34|Community 34]]
- [[_COMMUNITY_Community 35|Community 35]]
- [[_COMMUNITY_Community 36|Community 36]]
- [[_COMMUNITY_Community 37|Community 37]]
- [[_COMMUNITY_Community 38|Community 38]]
- [[_COMMUNITY_Community 39|Community 39]]
- [[_COMMUNITY_Community 40|Community 40]]
- [[_COMMUNITY_Community 41|Community 41]]
- [[_COMMUNITY_Community 42|Community 42]]
- [[_COMMUNITY_Community 43|Community 43]]
- [[_COMMUNITY_Community 44|Community 44]]
- [[_COMMUNITY_Community 45|Community 45]]
- [[_COMMUNITY_Community 46|Community 46]]
- [[_COMMUNITY_Community 47|Community 47]]
- [[_COMMUNITY_Community 48|Community 48]]
- [[_COMMUNITY_Community 49|Community 49]]
- [[_COMMUNITY_Community 50|Community 50]]
- [[_COMMUNITY_Community 51|Community 51]]
- [[_COMMUNITY_Community 52|Community 52]]
- [[_COMMUNITY_Community 53|Community 53]]
- [[_COMMUNITY_Community 54|Community 54]]
- [[_COMMUNITY_Community 55|Community 55]]
- [[_COMMUNITY_Community 56|Community 56]]
- [[_COMMUNITY_Community 57|Community 57]]
- [[_COMMUNITY_Community 58|Community 58]]
- [[_COMMUNITY_Community 60|Community 60]]
- [[_COMMUNITY_Community 61|Community 61]]

## God Nodes (most connected - your core abstractions)
1. `ProfileStore` - 53 edges
2. `UserProfile` - 19 edges
3. `ShiftProfileTests` - 16 edges
4. `main()` - 14 edges
5. `render_profile_shift_panel()` - 13 edges
6. `main()` - 13 edges
7. `explain_individual()` - 12 edges
8. `calculate_shift_aware_profile_anomaly()` - 11 edges
9. `process_chunk()` - 9 edges
10. `_profile_adjustments_for()` - 8 edges

## Surprising Connections (you probably didn't know these)
- `Render a DataFrame as a styled dark HTML table (bypasses iframe isolation).` --uses--> `ProfileStore`  [INFERRED]
  app.py → user_profiles.py
- `For each user: compute population stats using ALL OTHER users (leave-one-out).` --uses--> `ProfileStore`  [INFERRED]
  app.py → user_profiles.py
- `Compare this user's values against the rest-of-population baseline.     Z-score` --uses--> `ProfileStore`  [INFERRED]
  app.py → user_profiles.py
- `user x day activity table produced by explore_data.py (real data).` --uses--> `ProfileStore`  [INFERRED]
  app.py → user_profiles.py
- `Real login counts per (hour, day-of-week) from logon.csv.` --uses--> `ProfileStore`  [INFERRED]
  app.py → user_profiles.py

## Hyperedges (group relationships)
- **ExactData Dataset Components** — license_txt, readme_txt, logon_csv, device_csv, http_csv, email_csv, file_csv, psychometric_csv [EXTRACTED 1.00]
- **Insider Threat Detection Analysis Pipeline** — test_data_files, anomaly_detection_features, insider_threats, red_team_scenarios, lightgbm_model, random_forest_model, auc_score, high_risk_users [INFERRED 0.75]
- **User Risk Level Categories** — low_risk_category, medium_risk_category, high_risk_category, risk_distribution_png [EXTRACTED 1.00]
- **Top Risk Prediction Features** — logon_hour_variability, device_event_count, email_recipient_count, file_copy_frequency, http_activity, shap_summary_png [EXTRACTED 1.00]
- **Model Evaluation Metrics** — lightgbm_model, random_forest_model, auc_score, accuracy_score, report_pdf [EXTRACTED 1.00]

## Communities

### Community 0 - "Community 0"
Cohesion: 0.08
Nodes (37): load_features(), main(), precision_at_k(), evaluate_hybrid.py  Honest, independent evaluation of the project's hybrid risk, Load features with real user IDs., recall_at_k(), build_rule_label(), calculate_drift_score() (+29 more)

### Community 1 - "Community 1"
Cohesion: 0.09
Nodes (26): Single risk path through the shared engine.      - If the frame already carrie, recalculate_risk(), Quick test with sample data., Process a chunk of data with profile-based anomaly detection., Run real-time monitoring loop., get_attack_types_list(), get_severity_color(), _load_models() (+18 more)

### Community 2 - "Community 2"
Cohesion: 0.11
Nodes (24): build_baselines(), _cell_class(), _format_feature_value(), _has_configured_profiles(), _inject_css_once(), load_daily_activity_cached(), load_hourly_logons_cached(), load_profile_store_cached() (+16 more)

### Community 3 - "Community 3"
Cohesion: 0.09
Nodes (21): _events_per_day(), process_chunk(), quick_test(), realtime_system.py  Simulated streaming monitor.  IMPORTANT (research integrity), Run the simulated streaming loop over logon.csv.      logon.csv is sorted by USE, Quick test with sample data., Dataset-wide mean logon events per day (from the daily table)., Process a chunk of raw logon events using the shared profile engine.      scale (+13 more)

### Community 4 - "Community 4"
Cohesion: 0.13
Nodes (17): load_explanation_assets_cached(), build_explainer(), _expected_value_for_class(), explain_individual(), _feature_order(), load_assets(), _positive_class_index(), _positive_class_shap() (+9 more)

### Community 5 - "Community 5"
Cohesion: 0.12
Nodes (13): _format_clock(), from_dict(), _normalise_clock(), Remove the configured shift while keeping the profile intact., Return (start_time, end_time) or None when unconfigured/invalid., Whether a datetime/time falls inside the configured shift., Compute z-score for a feature based on user's own baseline., Check if features are anomalous compared to user's baseline. (+5 more)

### Community 6 - "Community 6"
Cohesion: 0.17
Nodes (12): apply_profile_adjustments(), calculate_shift_aware_profile_anomaly(), _known_alert(), Compute shift-aware profile anomalies for configured users.      The generic aft, Return a known alert label, or None for missing/invalid values., Keep the current alert current and retain higher prior alerts.      ``alert`` is, Apply shift-aware profile rows and recalculate hybrid risk.      ml_prob and glo, reconcile_alerts_with_history() (+4 more)

### Community 7 - "Community 7"
Cohesion: 0.13
Nodes (13): get_user_vs_normal(), Compare this user's values against the rest-of-population baseline.     Z-score, Show existing rule thresholds separately from SHAP., Profile/shift explanation, explicitly separate from model SHAP., render_profile_signals(), render_rule_signals(), _credential(), login() (+5 more)

### Community 8 - "Community 8"
Cohesion: 0.22
Nodes (13): compute_evidence(), load_device_connects(), load_emails_with_ext_flag(), load_file_copies(), load_logon(), main(), build_ground_truth.py  Independent ground-truth construction for the insider-thr, email.csv streamed once, with an 'ext_bytes' column (outgoing email     bytes to (+5 more)

### Community 9 - "Community 9"
Cohesion: 0.29
Nodes (10): build_daily_activity(), build_features(), load_device(), load_emails(), load_file_copies(), load_logon(), main(), explore_data.py  Authoritative feature-generation pipeline (research/production (+2 more)

### Community 10 - "Community 10"
Cohesion: 0.67
Nodes (1): AppIntegrationTests

### Community 11 - "Community 11"
Cohesion: 0.67
Nodes (3): Dataset Release 4 Documentation, Insider Threat Detection Results Report, Risk Distribution Pie Chart

### Community 13 - "Community 13"
Cohesion: 1.0
Nodes (1): Coarse profile maturity, based only on the observed days.

### Community 15 - "Community 15"
Cohesion: 1.0
Nodes (1): Render a DataFrame as a styled dark HTML table (bypasses iframe isolation).

### Community 16 - "Community 16"
Cohesion: 1.0
Nodes (1): Single risk path through the shared engine.      - If the frame already carrie

### Community 17 - "Community 17"
Cohesion: 1.0
Nodes (1): For each user: compute population stats using ALL OTHER users (leave-one-out).

### Community 18 - "Community 18"
Cohesion: 1.0
Nodes (1): Compare this user's values against the rest-of-population baseline.     Z-score

### Community 19 - "Community 19"
Cohesion: 1.0
Nodes (1): user x day activity table produced by explore_data.py (real data).

### Community 20 - "Community 20"
Cohesion: 1.0
Nodes (1): Real login counts per (hour, day-of-week) from logon.csv.

### Community 21 - "Community 21"
Cohesion: 1.0
Nodes (1): Baseline experiment rule label (train_model.py legacy formula).      This label

### Community 22 - "Community 22"
Cohesion: 1.0
Nodes (1): Numeric feature columns used by the ML components.

### Community 23 - "Community 23"
Cohesion: 1.0
Nodes (1): Out-of-fold RandomForest predict_proba (n_estimators=100).      Each fold: Stand

### Community 24 - "Community 24"
Cohesion: 1.0
Nodes (1): Out-of-fold IsolationForest continuous anomaly score.      score_samples is more

### Community 25 - "Community 25"
Cohesion: 1.0
Nodes (1): Temporal profile anomaly: max z-score of the user's RECENT (7-day)     daily rat

### Community 26 - "Community 26"
Cohesion: 1.0
Nodes (1): Continuous hybrid risk + categorical final_risk.      hybrid_risk is intentional

### Community 27 - "Community 27"
Cohesion: 1.0
Nodes (1): hybrid_risk -> display category: 0 low, 1 suspicious, 2 high.

### Community 28 - "Community 28"
Cohesion: 1.0
Nodes (1): final_risk (int 0/1/2 or string level) -> alert label.

### Community 29 - "Community 29"
Cohesion: 1.0
Nodes (1): Per-user behavioral drift: recent 7-day mean vs own historical     30-day baseli

### Community 30 - "Community 30"
Cohesion: 1.0
Nodes (1): Fit scaler + RandomForest on the 80% training split ONLY.      Used for inferenc

### Community 31 - "Community 31"
Cohesion: 1.0
Nodes (1): Transform with the FITTED scaler and predict probabilities.

### Community 32 - "Community 32"
Cohesion: 1.0
Nodes (1): Load the user x day activity table (built by explore_data.py).

### Community 33 - "Community 33"
Cohesion: 1.0
Nodes (1): User-specific behavioral profile for anomaly detection.

### Community 34 - "Community 34"
Cohesion: 1.0
Nodes (1): Add new data point and update baseline incrementally.

### Community 35 - "Community 35"
Cohesion: 1.0
Nodes (1): Compute z-score for a feature based on user's own baseline.

### Community 36 - "Community 36"
Cohesion: 1.0
Nodes (1): Check if features are anomalous compared to user's baseline.

### Community 37 - "Community 37"
Cohesion: 1.0
Nodes (1): Return confidence based on data points collected.

### Community 38 - "Community 38"
Cohesion: 1.0
Nodes (1): Storage manager for user profiles.

### Community 39 - "Community 39"
Cohesion: 1.0
Nodes (1): Load profiles from storage.

### Community 40 - "Community 40"
Cohesion: 1.0
Nodes (1): Save profiles to storage.

### Community 41 - "Community 41"
Cohesion: 1.0
Nodes (1): Get or create profile for user.

### Community 42 - "Community 42"
Cohesion: 1.0
Nodes (1): Update profile with new data point.

### Community 43 - "Community 43"
Cohesion: 1.0
Nodes (1): Check if user has enough data for reliable profiling.

### Community 44 - "Community 44"
Cohesion: 1.0
Nodes (1): Get confidence score for user's profile.

### Community 45 - "Community 45"
Cohesion: 1.0
Nodes (1): Build user profiles from a DataFrame.

### Community 46 - "Community 46"
Cohesion: 1.0
Nodes (1): Load existing profiles.

### Community 47 - "Community 47"
Cohesion: 1.0
Nodes (1): Build temporal user baselines from the user x day activity table.      Concept (

### Community 48 - "Community 48"
Cohesion: 1.0
Nodes (1): Z-score of recent daily rates against the profile's historical     baseline. Ret

### Community 49 - "Community 49"
Cohesion: 1.0
Nodes (1): Render a DataFrame as a styled dark HTML table (bypasses iframe isolation).

### Community 50 - "Community 50"
Cohesion: 1.0
Nodes (1): For each user: compute population stats using ALL OTHER users (leave-one-out).

### Community 51 - "Community 51"
Cohesion: 1.0
Nodes (1): Compare this user's values against the rest-of-population baseline.     Z-score

### Community 52 - "Community 52"
Cohesion: 1.0
Nodes (1): Replicate explore_data.py's feature pipeline on the FULL raw logs so     feature

### Community 53 - "Community 53"
Cohesion: 1.0
Nodes (1): Load features with real user IDs; prefer the rebuilt dataset.

### Community 54 - "Community 54"
Cohesion: 1.0
Nodes (1): Replicate train_model.py feature/label logic on the loaded df.

### Community 55 - "Community 55"
Cohesion: 1.0
Nodes (1): Simulate an insider threat attack.          Args:         df: DataFrame with use

### Community 56 - "Community 56"
Cohesion: 1.0
Nodes (1): Recalculate risk score after attack modifications.

### Community 57 - "Community 57"
Cohesion: 1.0
Nodes (1): Return list of available attack types.

### Community 58 - "Community 58"
Cohesion: 1.0
Nodes (1): Return color for severity level.

### Community 60 - "Community 60"
Cohesion: 1.0
Nodes (1): ExactData End User Agreement

### Community 61 - "Community 61"
Cohesion: 1.0
Nodes (1): SHAP Feature Importance Summary

## Knowledge Gaps
- **116 isolated node(s):** `Read an auth credential from Streamlit secrets or the environment.`, `build_ground_truth.py  Independent ground-truth construction for the insider-thr`, `Per-terminated-user exfiltration evidence.      Dimensions (all documented in da`, `email.csv streamed once, with an 'ext_bytes' column (outgoing email     bytes to`, `Check that data/final_features.csv rows correspond to the sorted     unique user` (+111 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **Thin community `Community 10`** (3 nodes): `AppIntegrationTests`, `.test_dashboard_renders_without_exception_after_login()`, `test_app_integration.py`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 13`** (1 nodes): `Coarse profile maturity, based only on the observed days.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 15`** (1 nodes): `Render a DataFrame as a styled dark HTML table (bypasses iframe isolation).`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 16`** (1 nodes): `Single risk path through the shared engine.      - If the frame already carrie`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 17`** (1 nodes): `For each user: compute population stats using ALL OTHER users (leave-one-out).`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 18`** (1 nodes): `Compare this user's values against the rest-of-population baseline.     Z-score`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 19`** (1 nodes): `user x day activity table produced by explore_data.py (real data).`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 20`** (1 nodes): `Real login counts per (hour, day-of-week) from logon.csv.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 21`** (1 nodes): `Baseline experiment rule label (train_model.py legacy formula).      This label`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 22`** (1 nodes): `Numeric feature columns used by the ML components.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 23`** (1 nodes): `Out-of-fold RandomForest predict_proba (n_estimators=100).      Each fold: Stand`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 24`** (1 nodes): `Out-of-fold IsolationForest continuous anomaly score.      score_samples is more`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 25`** (1 nodes): `Temporal profile anomaly: max z-score of the user's RECENT (7-day)     daily rat`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 26`** (1 nodes): `Continuous hybrid risk + categorical final_risk.      hybrid_risk is intentional`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 27`** (1 nodes): `hybrid_risk -> display category: 0 low, 1 suspicious, 2 high.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 28`** (1 nodes): `final_risk (int 0/1/2 or string level) -> alert label.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 29`** (1 nodes): `Per-user behavioral drift: recent 7-day mean vs own historical     30-day baseli`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 30`** (1 nodes): `Fit scaler + RandomForest on the 80% training split ONLY.      Used for inferenc`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 31`** (1 nodes): `Transform with the FITTED scaler and predict probabilities.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 32`** (1 nodes): `Load the user x day activity table (built by explore_data.py).`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 33`** (1 nodes): `User-specific behavioral profile for anomaly detection.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 34`** (1 nodes): `Add new data point and update baseline incrementally.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 35`** (1 nodes): `Compute z-score for a feature based on user's own baseline.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 36`** (1 nodes): `Check if features are anomalous compared to user's baseline.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 37`** (1 nodes): `Return confidence based on data points collected.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 38`** (1 nodes): `Storage manager for user profiles.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 39`** (1 nodes): `Load profiles from storage.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 40`** (1 nodes): `Save profiles to storage.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 41`** (1 nodes): `Get or create profile for user.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 42`** (1 nodes): `Update profile with new data point.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 43`** (1 nodes): `Check if user has enough data for reliable profiling.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 44`** (1 nodes): `Get confidence score for user's profile.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 45`** (1 nodes): `Build user profiles from a DataFrame.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 46`** (1 nodes): `Load existing profiles.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 47`** (1 nodes): `Build temporal user baselines from the user x day activity table.      Concept (`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 48`** (1 nodes): `Z-score of recent daily rates against the profile's historical     baseline. Ret`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 49`** (1 nodes): `Render a DataFrame as a styled dark HTML table (bypasses iframe isolation).`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 50`** (1 nodes): `For each user: compute population stats using ALL OTHER users (leave-one-out).`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 51`** (1 nodes): `Compare this user's values against the rest-of-population baseline.     Z-score`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 52`** (1 nodes): `Replicate explore_data.py's feature pipeline on the FULL raw logs so     feature`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 53`** (1 nodes): `Load features with real user IDs; prefer the rebuilt dataset.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 54`** (1 nodes): `Replicate train_model.py feature/label logic on the loaded df.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 55`** (1 nodes): `Simulate an insider threat attack.          Args:         df: DataFrame with use`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 56`** (1 nodes): `Recalculate risk score after attack modifications.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 57`** (1 nodes): `Return list of available attack types.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 58`** (1 nodes): `Return color for severity level.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 60`** (1 nodes): `ExactData End User Agreement`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 61`** (1 nodes): `SHAP Feature Importance Summary`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `ProfileStore` connect `Community 1` to `Community 0`, `Community 2`, `Community 3`, `Community 5`, `Community 6`, `Community 7`?**
  _High betweenness centrality (0.211) - this node is a cross-community bridge._
- **Why does `explain_individual()` connect `Community 4` to `Community 2`, `Community 7`?**
  _High betweenness centrality (0.086) - this node is a cross-community bridge._
- **Why does `UserProfile` connect `Community 5` to `Community 3`, `Community 6`, `Community 7`?**
  _High betweenness centrality (0.069) - this node is a cross-community bridge._
- **Are the 40 inferred relationships involving `ProfileStore` (e.g. with `Render a DataFrame as a styled dark HTML table (bypasses iframe isolation).` and `Single risk path through the shared engine.      - If the frame already carrie`) actually correct?**
  _`ProfileStore` has 40 INFERRED edges - model-reasoned connections that need verification._
- **Are the 3 inferred relationships involving `UserProfile` (e.g. with `ShiftProfileTests` and `build_case()`) actually correct?**
  _`UserProfile` has 3 INFERRED edges - model-reasoned connections that need verification._
- **Are the 2 inferred relationships involving `ShiftProfileTests` (e.g. with `ProfileStore` and `UserProfile`) actually correct?**
  _`ShiftProfileTests` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Are the 10 inferred relationships involving `main()` (e.g. with `build_rule_label()` and `feature_matrix()`) actually correct?**
  _`main()` has 10 INFERRED edges - model-reasoned connections that need verification._