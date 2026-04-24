# Graph Report - .  (2026-04-24)

## Corpus Check
- Corpus is ~5,230 words - fits in a single context window. You may not need a graph.

## Summary
- 53 nodes · 55 edges · 8 communities detected
- Extraction: 78% EXTRACTED · 22% INFERRED · 0% AMBIGUOUS · INFERRED: 12 edges (avg confidence: 0.76)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- [[_COMMUNITY_ExactData Dataset|ExactData Dataset]]
- [[_COMMUNITY_Device & File Features|Device & File Features]]
- [[_COMMUNITY_ML Models & Evaluation|ML Models & Evaluation]]
- [[_COMMUNITY_Risk Distribution|Risk Distribution]]
- [[_COMMUNITY_Graphify Tool|Graphify Tool]]
- [[_COMMUNITY_Email Features|Email Features]]
- [[_COMMUNITY_Logon Features|Logon Features]]
- [[_COMMUNITY_CMU SEI Agreement|CMU SEI Agreement]]

## God Nodes (most connected - your core abstractions)
1. `Dataset Release 4 Documentation` - 12 edges
2. `Insider Threat Detection Results Report` - 9 edges
3. `SHAP Feature Importance Summary` - 7 edges
4. `Test Data Files` - 4 edges
5. `LightGBM Model` - 4 edges
6. `Random Forest Model` - 4 edges
7. `Risk Distribution Pie Chart` - 4 edges
8. `USB Device Usage Risk Indicator` - 3 edges
9. `Email Behavior Change Risk Indicator` - 3 edges
10. `Logon Anomaly Risk Indicator` - 3 edges

## Surprising Connections (you probably didn't know these)
- `File Copy Frequency` --semantically_similar_to--> `File Copy Events Data`  [INFERRED] [semantically similar]
  results/shap_summary.png → data/readme.txt
- `Test Data Files` --conceptually_related_to--> `Insider Threat Detection Results Report`  [INFERRED]
  data/license.txt → results/report.pdf
- `Dataset Release 4 Documentation` --conceptually_related_to--> `Insider Threat Detection Results Report`  [INFERRED]
  data/readme.txt → results/report.pdf
- `Logon Events Data` --shares_data_with--> `Logon Anomaly Risk Indicator`  [INFERRED]
  data/readme.txt → results/report.pdf
- `Device Usage Data` --shares_data_with--> `USB Device Usage Risk Indicator`  [INFERRED]
  data/readme.txt → results/report.pdf

## Hyperedges (group relationships)
- **ExactData Dataset Components** — license_txt, readme_txt, logon_csv, device_csv, http_csv, email_csv, file_csv, psychometric_csv [EXTRACTED 1.00]
- **Insider Threat Detection Analysis Pipeline** — test_data_files, anomaly_detection_features, insider_threats, red_team_scenarios, lightgbm_model, random_forest_model, auc_score, high_risk_users [INFERRED 0.75]
- **User Risk Level Categories** — low_risk_category, medium_risk_category, high_risk_category, risk_distribution_png [EXTRACTED 1.00]
- **Top Risk Prediction Features** — logon_hour_variability, device_event_count, email_recipient_count, file_copy_frequency, http_activity, shap_summary_png [EXTRACTED 1.00]
- **Model Evaluation Metrics** — lightgbm_model, random_forest_model, auc_score, accuracy_score, report_pdf [EXTRACTED 1.00]

## Communities

### Community 0 - "ExactData Dataset"
Cohesion: 0.22
Nodes (11): Anomaly Detection Features, Big Five Personality Traits, ExactData Dynamic Data Generator (DDG), ExactData LLC, HTTP Browsing Data, Insider Threat Actors, ExactData End User Agreement, Psychometric Scores Data (+3 more)

### Community 1 - "Device & File Features"
Cohesion: 0.29
Nodes (7): Device Usage Data, Device Event Count, File Copy Frequency, File Copy Events Data, HTTP Activity Feature, SHAP Feature Importance Summary, USB Device Usage Risk Indicator

### Community 2 - "ML Models & Evaluation"
Cohesion: 0.47
Nodes (6): Accuracy Score, Area Under Curve Score, High Risk User Predictions, LightGBM Model, Random Forest Model, Insider Threat Detection Results Report

### Community 3 - "Risk Distribution"
Cohesion: 0.5
Nodes (4): High Risk Category (7%), Low Risk Category (75%), Medium Risk Category (18%), Risk Distribution Pie Chart

### Community 5 - "Graphify Tool"
Cohesion: 0.67
Nodes (2): Graphify Knowledge Graph Tool, Graphify Output Directory

### Community 6 - "Email Features"
Cohesion: 0.67
Nodes (3): Email Behavior Change Risk Indicator, Email Communication Data, Email Recipient Count

### Community 7 - "Logon Features"
Cohesion: 0.67
Nodes (3): Logon Anomaly Risk Indicator, Logon Events Data, Logon Hour Variability

### Community 12 - "CMU SEI Agreement"
Cohesion: 1.0
Nodes (2): Carnegie Mellon University, SEI Agreement #12-00121-EXP-000

## Knowledge Gaps
- **12 isolated node(s):** `Graphify Output Directory`, `ExactData End User Agreement`, `Carnegie Mellon University`, `SEI Agreement #12-00121-EXP-000`, `HTTP Browsing Data` (+7 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **Thin community `Graphify Tool`** (3 nodes): `AGENTS.md`, `Graphify Knowledge Graph Tool`, `Graphify Output Directory`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.
- **Thin community `CMU SEI Agreement`** (2 nodes): `Carnegie Mellon University`, `SEI Agreement #12-00121-EXP-000`
  Too small to be a meaningful cluster - may be noise or needs more connections extracted.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Insider Threat Detection Results Report` connect `ML Models & Evaluation` to `ExactData Dataset`, `Device & File Features`, `Risk Distribution`, `Email Features`, `Logon Features`?**
  _High betweenness centrality (0.217) - this node is a cross-community bridge._
- **Why does `Dataset Release 4 Documentation` connect `ExactData Dataset` to `Device & File Features`, `ML Models & Evaluation`, `Email Features`, `Logon Features`?**
  _High betweenness centrality (0.195) - this node is a cross-community bridge._
- **Why does `Risk Distribution Pie Chart` connect `Risk Distribution` to `ML Models & Evaluation`?**
  _High betweenness centrality (0.070) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `Dataset Release 4 Documentation` (e.g. with `ExactData Dynamic Data Generator (DDG)` and `Insider Threat Detection Results Report`) actually correct?**
  _`Dataset Release 4 Documentation` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Are the 2 inferred relationships involving `Insider Threat Detection Results Report` (e.g. with `Test Data Files` and `Dataset Release 4 Documentation`) actually correct?**
  _`Insider Threat Detection Results Report` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Are the 2 inferred relationships involving `SHAP Feature Importance Summary` (e.g. with `LightGBM Model` and `Random Forest Model`) actually correct?**
  _`SHAP Feature Importance Summary` has 2 INFERRED edges - model-reasoned connections that need verification._
- **What connects `Graphify Output Directory`, `ExactData End User Agreement`, `Carnegie Mellon University` to the rest of the system?**
  _12 weakly-connected nodes found - possible documentation gaps or missing edges._