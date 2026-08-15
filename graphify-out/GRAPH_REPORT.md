# Graph Report - major project  (2026-08-15)

## Corpus Check
- 13 files · ~147,200 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 166 nodes · 231 edges · 21 communities detected
- Extraction: 75% EXTRACTED · 25% INFERRED · 0% AMBIGUOUS · INFERRED: 58 edges (avg confidence: 0.72)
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
- [[_COMMUNITY_Community 12|Community 12]]
- [[_COMMUNITY_Community 13|Community 13]]
- [[_COMMUNITY_Community 14|Community 14]]
- [[_COMMUNITY_Community 15|Community 15]]
- [[_COMMUNITY_Community 16|Community 16]]
- [[_COMMUNITY_Community 17|Community 17]]
- [[_COMMUNITY_Community 18|Community 18]]
- [[_COMMUNITY_Community 19|Community 19]]
- [[_COMMUNITY_Community 20|Community 20]]
- [[_COMMUNITY_Community 21|Community 21]]
- [[_COMMUNITY_Community 23|Community 23]]
- [[_COMMUNITY_Community 24|Community 24]]

## God Nodes (most connected - your core abstractions)
1. `ProfileStore` - 31 edges
2. `main()` - 14 edges
3. `main()` - 12 edges
4. `process_chunk()` - 9 edges
5. `UserProfile` - 9 edges
6. `main()` - 8 edges
7. `main()` - 7 edges
8. `build_temporal_profiles()` - 7 edges
9. `recompute_risk()` - 6 edges
10. `compute_evidence()` - 5 edges

## Surprising Connections (you probably didn't know these)
- `evaluate_hybrid.py  Honest, independent evaluation of the project's hybrid risk` --uses--> `ProfileStore`  [INFERRED]
  evaluate_hybrid.py → user_profiles.py
- `Load features with real user IDs.` --uses--> `ProfileStore`  [INFERRED]
  evaluate_hybrid.py → user_profiles.py
- `Dataset-wide mean logon events per day (from the daily table).` --uses--> `ProfileStore`  [INFERRED]
  realtime_system.py → user_profiles.py
- `Process a chunk of raw logon events using the shared profile engine.      scale` --uses--> `ProfileStore`  [INFERRED]
  realtime_system.py → user_profiles.py
- `Run the simulated streaming loop over logon.csv.      logon.csv is sorted by USE` --uses--> `ProfileStore`  [INFERRED]
  realtime_system.py → user_profiles.py

## Hyperedges (group relationships)
- **ExactData Dataset Components** — license_txt, readme_txt, logon_csv, device_csv, http_csv, email_csv, file_csv, psychometric_csv [EXTRACTED 1.00]
- **Insider Threat Detection Analysis Pipeline** — test_data_files, anomaly_detection_features, insider_threats, red_team_scenarios, lightgbm_model, random_forest_model, auc_score, high_risk_users [INFERRED 0.75]
- **User Risk Level Categories** — low_risk_category, medium_risk_category, high_risk_category, risk_distribution_png [EXTRACTED 1.00]
- **Top Risk Prediction Features** — logon_hour_variability, device_event_count, email_recipient_count, file_copy_frequency, http_activity, shap_summary_png [EXTRACTED 1.00]
- **Model Evaluation Metrics** — lightgbm_model, random_forest_model, auc_score, accuracy_score, report_pdf [EXTRACTED 1.00]

## Communities

### Community 0 - "Community 0"
Cohesion: 0.09
Nodes (31): load_features(), main(), precision_at_k(), evaluate_hybrid.py  Honest, independent evaluation of the project's hybrid risk, Load features with real user IDs., recall_at_k(), build_rule_label(), calculate_drift_score() (+23 more)

### Community 1 - "Community 1"
Cohesion: 0.11
Nodes (21): Quick test with sample data., Process a chunk of data with profile-based anomaly detection., Run real-time monitoring loop., get_attack_types_list(), get_severity_color(), _load_models(), _load_profile_store(), simulator.py  Insider-threat attack simulator. Attacks modify the RAW aggregate (+13 more)

### Community 2 - "Community 2"
Cohesion: 0.12
Nodes (12): build_profiles_from_dataframe(), build_temporal_profiles(), from_dict(), Save profiles to storage., Build user profiles from a DataFrame., Add new data point and update baseline incrementally., Build temporal user baselines from the user x day activity table.      Concept (, Compute z-score for a feature based on user's own baseline. (+4 more)

### Community 3 - "Community 3"
Cohesion: 0.13
Nodes (16): _events_per_day(), process_chunk(), quick_test(), realtime_system.py  Simulated streaming monitor.  IMPORTANT (research integrity), Run the simulated streaming loop over logon.csv.      logon.csv is sorted by USE, Quick test with sample data., Dataset-wide mean logon events per day (from the daily table)., Process a chunk of raw logon events using the shared profile engine.      scale (+8 more)

### Community 4 - "Community 4"
Cohesion: 0.12
Nodes (14): build_baselines(), _cell_class(), get_user_vs_normal(), _inject_css_once(), load_daily_activity_cached(), load_hourly_logons_cached(), Render a DataFrame as a styled dark HTML table (bypasses iframe isolation)., Single risk path through the shared engine.      - If the frame already carrie (+6 more)

### Community 5 - "Community 5"
Cohesion: 0.22
Nodes (13): compute_evidence(), load_device_connects(), load_emails_with_ext_flag(), load_file_copies(), load_logon(), main(), build_ground_truth.py  Independent ground-truth construction for the insider-thr, email.csv streamed once, with an 'ext_bytes' column (outgoing email     bytes to (+5 more)

### Community 6 - "Community 6"
Cohesion: 0.29
Nodes (10): build_daily_activity(), build_features(), load_device(), load_emails(), load_file_copies(), load_logon(), main(), explore_data.py  Authoritative feature-generation pipeline (research/production (+2 more)

### Community 7 - "Community 7"
Cohesion: 0.5
Nodes (3): generate_report(), report.py -- SOC PDF report built from the REAL pipeline output (results/final_o, Build results/report.pdf from the engine output frame.

### Community 8 - "Community 8"
Cohesion: 0.67
Nodes (3): Dataset Release 4 Documentation, Insider Threat Detection Results Report, Risk Distribution Pie Chart

### Community 12 - "Community 12"
Cohesion: 1.0
Nodes (1): Render a DataFrame as a styled dark HTML table (bypasses iframe isolation).

### Community 13 - "Community 13"
Cohesion: 1.0
Nodes (1): For each user: compute population stats using ALL OTHER users (leave-one-out).

### Community 14 - "Community 14"
Cohesion: 1.0
Nodes (1): Compare this user's values against the rest-of-population baseline.     Z-score

### Community 15 - "Community 15"
Cohesion: 1.0
Nodes (1): Replicate explore_data.py's feature pipeline on the FULL raw logs so     feature

### Community 16 - "Community 16"
Cohesion: 1.0
Nodes (1): Load features with real user IDs; prefer the rebuilt dataset.

### Community 17 - "Community 17"
Cohesion: 1.0
Nodes (1): Replicate train_model.py feature/label logic on the loaded df.

### Community 18 - "Community 18"
Cohesion: 1.0
Nodes (1): Simulate an insider threat attack.          Args:         df: DataFrame with use

### Community 19 - "Community 19"
Cohesion: 1.0
Nodes (1): Recalculate risk score after attack modifications.

### Community 20 - "Community 20"
Cohesion: 1.0
Nodes (1): Return list of available attack types.

### Community 21 - "Community 21"
Cohesion: 1.0
Nodes (1): Return color for severity level.

### Community 23 - "Community 23"
Cohesion: 1.0
Nodes (1): ExactData End User Agreement

### Community 24 - "Community 24"
Cohesion: 1.0
Nodes (1): SHAP Feature Importance Summary

## Knowledge Gaps
- **64 isolated node(s):** `Render a DataFrame as a styled dark HTML table (bypasses iframe isolation).`, `Single risk path through the shared engine.      - If the frame already carrie`, `For each user: compute population stats using ALL OTHER users (leave-one-out).`, `Compare this user's values against the rest-of-population baseline.     Z-score`, `user x day activity table produced by explore_data.py (real data).` (+59 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **Thin community `Community 12`** (1 nodes): `Render a DataFrame as a styled dark HTML table (bypasses iframe isolation).`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 13`** (1 nodes): `For each user: compute population stats using ALL OTHER users (leave-one-out).`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 14`** (1 nodes): `Compare this user's values against the rest-of-population baseline.     Z-score`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 15`** (1 nodes): `Replicate explore_data.py's feature pipeline on the FULL raw logs so     feature`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 16`** (1 nodes): `Load features with real user IDs; prefer the rebuilt dataset.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 17`** (1 nodes): `Replicate train_model.py feature/label logic on the loaded df.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 18`** (1 nodes): `Simulate an insider threat attack.          Args:         df: DataFrame with use`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 19`** (1 nodes): `Recalculate risk score after attack modifications.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 20`** (1 nodes): `Return list of available attack types.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 21`** (1 nodes): `Return color for severity level.`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 23`** (1 nodes): `ExactData End User Agreement`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `Community 24`** (1 nodes): `SHAP Feature Importance Summary`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `ProfileStore` connect `Community 1` to `Community 0`, `Community 2`, `Community 3`?**
  _High betweenness centrality (0.255) - this node is a cross-community bridge._
- **Why does `compute_evidence()` connect `Community 5` to `Community 2`, `Community 3`?**
  _High betweenness centrality (0.119) - this node is a cross-community bridge._
- **Why does `get_user_vs_normal()` connect `Community 4` to `Community 3`?**
  _High betweenness centrality (0.117) - this node is a cross-community bridge._
- **Are the 19 inferred relationships involving `ProfileStore` (e.g. with `evaluate_hybrid.py  Honest, independent evaluation of the project's hybrid risk` and `Load features with real user IDs.`) actually correct?**
  _`ProfileStore` has 19 INFERRED edges - model-reasoned connections that need verification._
- **Are the 10 inferred relationships involving `main()` (e.g. with `build_rule_label()` and `feature_matrix()`) actually correct?**
  _`main()` has 10 INFERRED edges - model-reasoned connections that need verification._
- **Are the 11 inferred relationships involving `main()` (e.g. with `load_daily_activity()` and `build_rule_label()`) actually correct?**
  _`main()` has 11 INFERRED edges - model-reasoned connections that need verification._
- **Are the 5 inferred relationships involving `process_chunk()` (e.g. with `.get()` and `recent_vs_baseline()`) actually correct?**
  _`process_chunk()` has 5 INFERRED edges - model-reasoned connections that need verification._