import pandas as pd
import matplotlib.pyplot as plt
import os
import shap

# ======================
# LOAD DATA
# ======================
df = pd.read_csv("data/final_features.csv")

# FIX: ensure user column exists
if 'user' not in df.columns:
    df = df.reset_index()

if 'index' in df.columns:
    df.rename(columns={'index': 'user'}, inplace=True)

df['user'] = df['user'].astype(str)

print(df.head())

# ======================
# LOAD USER PROFILES
# ======================
print("\nLoading user profiles...")
from user_profiles import load_profiles, ProfileStore

profile_store = load_profiles("data")

# Identify feature columns
feature_cols = df.select_dtypes(include=['number']).columns.tolist()
exclude_cols = ['user', 'label', 'risk_score', 'anomaly', 'final_risk', 'time']
feature_cols = [c for c in feature_cols if c not in exclude_cols]

# ======================
# RISK SCORE (Global)
# ======================
df['risk_score'] = (
    df['after_hours_ratio'] * 2 +
    df['high_activity'] * 2 +
    df['multi_pc_flag'] * 2 +
    df['email_anomaly'] * 1
)

df['label'] = df['risk_score'].apply(lambda x: 1 if x > 2 else 0)

# ======================
# MODEL DATA
# ======================
X = df.drop(columns=['user', 'label', 'risk_score'])
y = df['label']

# ======================
# TRAIN MODEL
# ======================
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

y_pred = model.predict(X_test)

print("\nModel Performance:")
print(classification_report(y_test, y_pred))

# ML probability score
df['ml_prob'] = model.predict_proba(X)[:, 1]

# ======================
# GLOBAL ANOMALY DETECTION (Isolation Forest)
# ======================
from sklearn.ensemble import IsolationForest

iso_model = IsolationForest(contamination=0.05, random_state=42)
iso_model.fit(X)

df['global_anomaly'] = iso_model.predict(X)
df['global_anomaly'] = df['global_anomaly'].apply(lambda x: 1 if x == -1 else 0)

# ======================
# PROFILE-BASED ANOMALY DETECTION (User-Specific)
# ======================
print("\nComputing profile-based anomaly scores...")

def compute_profile_anomaly(row, profile_store, feature_cols, threshold=2.0):
    """Compute anomaly score based on user's own baseline."""
    user_id = str(row['user'])
    
    if user_id not in profile_store.profiles:
        return 0, 0.0  # No profile, no anomaly
    
    profile = profile_store.profiles[user_id]
    confidence = profile.get_confidence()
    
    # Only use profile if we have enough data
    if confidence < 0.3:
        return 0, confidence
    
    # Compute z-scores for each feature
    max_z = 0.0
    anomalous_features = []
    
    for col in feature_cols:
        if col in row.index and col in profile.baseline_features:
            value = row[col]
            z = abs(profile.get_z_score(col, value))
            if z > threshold:
                max_z = max(max_z, z)
                anomalous_features.append((col, z))
    
    is_anomalous = 1 if max_z > threshold else 0
    return is_anomalous, confidence

# Apply profile-based anomaly detection
profile_results = df.apply(
    lambda row: compute_profile_anomaly(row, profile_store, feature_cols),
    axis=1
)
df['profile_anomaly'] = [r[0] for r in profile_results]
df['profile_confidence'] = [r[1] for r in profile_results]

# ======================
# WEIGHTED HYBRID SCORING (ML-Priority)
# ======================
# Weights: ML = 0.5, Global = 0.25, Profile = 0.25
ML_WEIGHT = 0.5
GLOBAL_WEIGHT = 0.25
PROFILE_WEIGHT = 0.25

df['ml_score'] = df['ml_prob'] * 2  # Scale to 0-2

# Adaptive profile weight based on confidence
df['adaptive_profile_weight'] = df['profile_confidence'].apply(
    lambda c: PROFILE_WEIGHT * c if c < 0.5 else PROFILE_WEIGHT
)

# Compute hybrid risk
df['hybrid_risk'] = (
    df['ml_score'] * ML_WEIGHT +
    df['global_anomaly'] * GLOBAL_WEIGHT * 2 +
    df['profile_anomaly'] * df['adaptive_profile_weight'] * 2
)

# Normalize hybrid risk to 0-2 scale
df['hybrid_risk'] = df['hybrid_risk'].clip(0, 2)

df['final_risk'] = df['hybrid_risk'].apply(lambda x: 2 if x >= 1.5 else 1 if x >= 0.5 else 0)

print(f"\nProfile-based anomalies detected: {df['profile_anomaly'].sum()}")
print(f"Hybrid risk distribution:\n{df['final_risk'].value_counts().sort_index()}")

# ======================
# DRIFT DETECTION (Per-User)
# ======================
df['baseline_login'] = df['total_logins'].mean()
df['drift_score'] = abs(df['total_logins'] - df['baseline_login'])

df['drift_flag'] = df['drift_score'].apply(
    lambda x: 1 if x > df['drift_score'].mean() else 0
)

# ======================
# ALERT SYSTEM
# ======================
def generate_alert(row):
    if row['final_risk'] >= 2:
        return "HIGH RISK"
    elif row['final_risk'] == 1:
        return "Suspicious"
    else:
        return "Normal"

df['alert'] = df.apply(generate_alert, axis=1)

# ======================
# VISUALIZATION
# ======================
plt.figure()
df['final_risk'].value_counts().sort_index().plot(kind='bar')
plt.title("User Risk Distribution (Hybrid)")
plt.xlabel("Risk Level")
plt.ylabel("Number of Users")
plt.savefig("results/risk_distribution.png")
plt.close()

# ======================
# SHAP
# ======================
print("\nRunning SHAP...")

os.makedirs("results", exist_ok=True)

explainer = shap.Explainer(model, X)
shap_values = explainer(X)

shap_values_class1 = shap_values[:, :, 1]

shap.plots.beeswarm(shap_values_class1, show=False)
plt.savefig("results/shap_summary.png")
plt.close()

# ======================
# SAVE OUTPUT
# ======================
df.to_csv("results/final_output.csv", index=False)

# Save profiles with new data
profile_store.save()

print("FINAL OUTPUT READY (Hybrid + User Profiles)")