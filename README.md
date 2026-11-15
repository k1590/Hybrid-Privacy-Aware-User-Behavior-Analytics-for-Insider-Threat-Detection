# Hybrid Privacy-Aware User Behavior Analytics for Insider Threat Detection

A hybrid insider-threat detection system and SOC dashboard built on the CMU CERT
Insider Threat Dataset (r4.2). The system combines supervised machine learning,
unsupervised anomaly detection, and shift-aware user behavioral profiles, then
explains each ranking with local SHAP values.

## Overview

External security controls are designed for outsiders. Insider threats come from
employees with legitimate access, so detection has to reason about **behavior over
time** rather than one-off events.

This project answers three questions:

1. **Which users look risky?** A continuous hybrid score ranks every user.
2. **Why?** Per-user SHAP values explain the model component; separate panels show
   profile/shift signals and deterministic rules.
3. **Compared to what?** Each user is compared to their own 30-day baseline and,
   when configured, their work shift, instead of a single global threshold.

## What's new in v2

- **Shift-aware profiles** — day, evening, night, and custom shift windows with
  off-shift and recent-vs-baseline timing deviations.
- **Individual SHAP explanations** — a genuine local explanation from the selected
  user's actual feature row, the saved scaler, and the production Random Forest.
  Global mean |SHAP| remains a separate model-level view.
- **Alert history reconciliation** — a later refresh cannot silently downgrade a
  higher prior alert; preserved alerts are marked in the output.
- **Redesigned authentication** — credentials come from Streamlit secrets or
  environment variables and are compared in constant time.
- **Automated tests** — profile-shift logic, local SHAP additivity, and dashboard
  integration.
- **Honest evaluation** — independent ground truth reconstructed from raw CERT
  logs; the leaky rule-label baseline is clearly separated.

## Architecture

```mermaid
flowchart TD
    A[Raw CERT logs<br/>logon, device, email, file, http] --> B[explore_data.py<br/>per-user feature engineering]
    B --> C[risk_engine.py<br/>shared hybrid engine]
    C --> D[Random Forest<br/>ml_score 50%]
    C --> E[Isolation Forest<br/>global anomaly 25%]
    C --> F[User profile<br/>30d vs 7d + shift 25%]
    D --> G[Continuous hybrid_risk]
    E --> G
    F --> G
    G --> H[Display level + alert history]
    H --> I[app.py Streamlit SOC dashboard]
    I --> J[auth.py]
    I --> K[explainability.py local SHAP]
    I --> L[simulator.py attack simulation]
    I --> M[report.py PDF report]
```

The hybrid ranking is:

```text
hybrid_risk = ml_score * 0.50
            + global_anomaly_score * 0.25 * 2
            + profile_anomaly * 0.25 * 2
```

`hybrid_risk` is continuous and unclipped. `final_risk` (`0` low, `1` suspicious,
`2` high) is a display category derived from it and is not used for ranking.

## Dashboard

| Tab | Contents |
|-----|----------|
| Dashboard | High-risk users, risk distribution, risk histogram, activity timeline |
| Users | Per-user details, peer comparison, 30-day vs 7-day baseline, shift configuration, local SHAP |
| Analytics | Feature relationships and population views |
| Analysis | Rule signals, profile signals, attack simulation |
| Settings | Filters, thresholds, theme, CSV export, PDF report |

## Dataset

Source: [CMU CERT Insider Threat Dataset r4.2](https://kilthub.cmu.edu/articles/dataset/Insider_Threat_Test_Dataset/12841247)
(the Kaggle mirror is `wellisonraul/cert-dataset-4-2`).

The pipeline expects these files in `data/`:

| File | Contents |
|------|----------|
| `logon.csv` | Logon/logoff events, users, PCs |
| `device.csv` | USB device connect/disconnect events |
| `email.csv` | Email metadata (sender, recipients, size, attachments) |
| `file.csv` | File-to-removable-media copy events |
| `http.csv` | Web browsing events |
| `psychometric.csv` | Big Five personality scores |
| `readme.txt`, `license.txt` | Dataset documentation and terms |

Raw data is **not** committed. `data/`, `results/`, model binaries, and credentials
are git-ignored.

## Quickstart

### 1. Clone and create a virtual environment

```bash
git clone https://github.com/k1590/Hybrid-Privacy-Aware-User-Behavior-Analytics-for-Insider-Threat-Detection.git
cd Hybrid-Privacy-Aware-User-Behavior-Analytics-for-Insider-Threat-Detection
python -m venv .venv
```

Activate it:

```bash
# Windows PowerShell
.\.venv\Scripts\Activate.ps1

# macOS / Linux
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Python 3.10+ is recommended (tested on Python 3.13).

### 2. Get the data

```bash
python download_dataset.py
```

The script prints a Kaggle cache path. Copy `logon.csv`, `device.csv`, `email.csv`,
`file.csv`, `http.csv`, `psychometric.csv`, `readme.txt`, and `license.txt` from
that path into `data/`.

> `http.csv` and `email.csv` are large (multi-GB). The feature pipeline is chunked,
> but expect the first run to take time and disk space.

### 3. Run the pipeline

Run from the repository root in this order:

```bash
python explore_data.py        # data/final_features.csv + results/user_daily_activity.csv
python build_ground_truth.py  # results/ground_truth.csv + audit files
python train_model.py         # models + results/final_output.csv + plots
python evaluate_hybrid.py     # results/evaluation_report.md + ranking_plot.png
python report.py              # results/report.pdf
```

### 4. Configure login credentials

Copy the example secrets file:

```bash
cp .streamlit/secrets.toml.example .streamlit/secrets.toml
```

Then set a strong username and password in `.streamlit/secrets.toml`:

```toml
[auth]
username = "your-username"
password = "change-me-to-a-strong-password"
```

Alternatively, set environment variables:

```bash
# Windows PowerShell
$env:SOC_USERNAME = "your-username"
$env:SOC_PASSWORD = "change-me-to-a-strong-password"

# macOS / Linux
export SOC_USERNAME="your-username"
export SOC_PASSWORD="change-me-to-a-strong-password"
```

The app fails closed with a configuration message if neither source is set. For
Streamlit Community Cloud, add the same `[auth]` values in the app's Secrets UI.

### 5. Run the dashboard

```bash
streamlit run app.py
```

### 6. Run the tests

```bash
python -m unittest discover -s tests -v
```

Tests require the generated `results/` artifacts (`final_output.csv`, saved models,
daily activity). `test_individual_shap.py` also requires `shap` to load correctly
on the host machine.

Optional streaming demo:

```bash
python realtime_system.py        # streams logon.csv
python realtime_system.py test   # quick sample
```

## Results

Evaluation is performed against independently reconstructed ground truth
(termination and exfiltration signatures from the raw logs), not the leaky
rule-derived label.

| Metric | Value |
|--------|-------|
| Users evaluated | 1,000 |
| Independent ground-truth actors | 2 |
| Hybrid ranking ROC-AUC | 0.9955 |
| PR-AUC | 0.2429 |
| Precision@10 | 0.20 |
| Recall@10 | 1.00 (2/2 threats) |
| Continuous hybrid_risk range | 0.003 – 1.734 |

The 100% accuracy figure from the original baseline experiment is **not** used:
its label is a deterministic function of the features, so the task is leaky by
construction. With only two positives, AUC is coarse and top-K metrics are the
primary comparison. See `results/evaluation_report.md` after running
`evaluate_hybrid.py`.

![Hybrid risk ranking](docs/assets/ranking_plot.png)

![Risk distribution](docs/assets/risk_distribution.png)

![Global SHAP summary](docs/assets/shap_summary.png)

## Privacy and security

- Only derived, per-user aggregates are used by the dashboard.
- Email bodies, URLs, file names, and raw event streams are never rendered.
- User identifiers are the pseudonymous CERT IDs, not employee names.
- Raw logs, generated results, models, and credentials are git-ignored.
- Login credentials are read from Streamlit secrets or environment variables and
  compared in constant time.
- The system is a research/analytics project, not a production SOC product; see
  limitations below.

## Project structure

```text
app.py                  Streamlit SOC dashboard
auth.py                 Login UI and secure credential handling
risk_engine.py          Shared hybrid risk, shift adjustments, alert reconciliation
user_profiles.py        Baselines, shift configuration, temporal profiles
explainability.py       Local SHAP for individual users
explore_data.py         Raw logs -> per-user behavioral features
build_ground_truth.py   Independent ground truth from raw logs
train_model.py          Models, profiles, drift, saved production artifacts
evaluate_hybrid.py      Ranking evaluation (AUC, precision/recall@K)
report.py               PDF SOC report
simulator.py            Attack simulation
realtime_system.py      Simulated streaming monitor
tests/                  Unit and integration tests
.streamlit/             Streamlit config and secrets example
docs/assets/            README figures
```

## Reproducibility notes

- `explore_data.py` uses the full dataset with chunked email/http processing; it
  does not fit a scaler. Scaling happens inside the model pipeline on training
  folds only.
- ML probabilities, scaling, and Isolation Forest scores are out-of-fold for the
  ranking evaluation.
- Production scaler/model artifacts are fitted on the 80% training split only.
- `data/`, `results/`, and generated artifacts are ignored; a fresh clone must
  regenerate them with the commands above.

## Limitations

- Profiles need roughly 30 observed days before they are reliable.
- The streaming module is a demonstration, not full per-event ML inference.
- Local SHAP explains the Random Forest component only, not the full hybrid score.
- Shift-aware scoring applies only to users with a configured shift window.
- Only two independent malicious actors exist, so AUC and top-K are coarse.
- Tested on one dataset (CMU CERT r4.2).

## Further documentation

See [`PROJECT_DOCUMENTATION.md`](PROJECT_DOCUMENTATION.md) for the architecture,
feature definitions, hybrid scoring, privacy design, evaluation methodology, and
viva/exam notes.

## Dataset and reuse

The dataset is distributed under its own license; it is not redistributed here.
This repository is an academic major project. Contact the author before reusing
the code or derived results.
