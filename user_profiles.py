import pandas as pd
import json
import os
from pathlib import Path
from datetime import datetime

class UserProfile:
    """User-specific behavioral profile for anomaly detection."""
    
    def __init__(self, user_id: str):
        self.user_id = user_id
        self.baseline_features = {}  # {feature: {'mean': float, 'std': float}}
        self.typical_hours = []      # List of hours user typically logs in
        self.typical_pcs = []         # List of PCs user typically uses
        self.activity_history = []    # Recent activity for incremental updates
        self.data_points = 0       # Number of data points seen
        self.created_at = datetime.now().isoformat()
        self.updated_at = datetime.now().isoformat()
    
    def add_data_point(self, features: dict, hour: int = None, pc: str = None):
        """Add new data point and update baseline incrementally."""
        self.data_points += 1
        self.activity_history.append(features)
        
        # Keep only last 100 points for incremental updates
        if len(self.activity_history) > 100:
            self.activity_history = self.activity_history[-100:]
        
        # Update baseline features (Welford's online algorithm)
        for feature, value in features.items():
            if feature not in self.baseline_features:
                self.baseline_features[feature] = {'mean': 0, 'std': 0, 'count': 0}
            
            count = self.baseline_features[feature]['count']
            mean = self.baseline_features[feature]['mean']
            std = self.baseline_features[feature]['std']
            
            # Incremental mean and std
            count += 1
            delta = value - mean
            mean += delta / count
            delta2 = value - mean
            std = ((count - 1) * std + delta * delta2) / count if count > 1 else 0
            std = max(std, 0.001)  # Avoid zero std
            
            self.baseline_features[feature] = {'mean': mean, 'std': std, 'count': count}
        
        # Track typical hours
        if hour is not None and hour not in self.typical_hours:
            if len(self.typical_hours) < 24:
                self.typical_hours.append(hour)
        
        # Track typical PCs
        if pc is not None and pc not in self.typical_pcs:
            if len(self.typical_pcs) < 10:
                self.typical_pcs.append(pc)
        
        self.updated_at = datetime.now().isoformat()
    
    def get_z_score(self, feature: str, value: float) -> float:
        """Compute z-score for a feature based on user's own baseline."""
        if feature not in self.baseline_features:
            return 0.0
        
        baseline = self.baseline_features[feature]
        if baseline['std'] == 0:
            return 0.0
        
        return (value - baseline['mean']) / baseline['std']
    
    def is_anomalous(self, features: dict, threshold: float = 2.0) -> dict:
        """Check if features are anomalous compared to user's baseline."""
        anomalies = {}
        for feature, value in features.items():
            z = self.get_z_score(feature, value)
            if abs(z) > threshold:
                anomalies[feature] = {'z_score': z, 'value': value}
        return anomalies
    
    def get_confidence(self) -> float:
        """Return confidence based on data points collected."""
        if self.data_points < 10:
            return 0.0
        elif self.data_points < 30:
            return (self.data_points - 10) / 20 * 0.5  # 0-0.5 for 10-30
        else:
            return min(1.0, 0.5 + (self.data_points - 30) / 70)  # 0.5-1.0 for 30+
    
    def to_dict(self) -> dict:
        return {
            'user_id': self.user_id,
            'baseline_features': self.baseline_features,
            'typical_hours': self.typical_hours,
            'typical_pcs': self.typical_pcs,
            'data_points': self.data_points,
            'created_at': self.created_at,
            'updated_at': self.updated_at
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> 'UserProfile':
        profile = cls(data['user_id'])
        profile.baseline_features = data.get('baseline_features', {})
        profile.typical_hours = data.get('typical_hours', [])
        profile.typical_pcs = data.get('typical_pcs', [])
        profile.data_points = data.get('data_points', 0)
        profile.created_at = data.get('created_at', datetime.now().isoformat())
        profile.updated_at = data.get('updated_at', datetime.now().isoformat())
        return profile


class ProfileStore:
    """Storage manager for user profiles."""
    
    def __init__(self, storage_dir: str = "data"):
        self.storage_dir = Path(storage_dir)
        self.json_path = self.storage_dir / "user_profiles.json"
        self.csv_path = self.storage_dir / "user_profiles.csv"
        self.profiles = {}
    
    def load(self) -> dict:
        """Load profiles from storage."""
        if self.json_path.exists():
            try:
                data = json.loads(self.json_path.read_text(encoding='utf-8'))
                for user_id, profile_data in data.items():
                    self.profiles[user_id] = UserProfile.from_dict(profile_data)
                print(f"Loaded {len(self.profiles)} user profiles")
            except Exception as e:
                print(f"Error loading profiles: {e}")
        return self.profiles
    
    def save(self):
        """Save profiles to storage."""
        data = {user_id: profile.to_dict() for user_id, profile in self.profiles.items()}
        
        # Save JSON
        self.json_path.write_text(json.dumps(data, indent=2), encoding='utf-8')
        
        # Save CSV (flattened for inspection)
        rows = []
        for user_id, profile in self.profiles.items():
            row = {'user_id': user_id, 'data_points': profile.data_points}
            for feature, stats in profile.baseline_features.items():
                row[f'{feature}_mean'] = stats['mean']
                row[f'{feature}_std'] = stats['std']
            rows.append(row)
        
        if rows:
            pd.DataFrame(rows).to_csv(self.csv_path, index=False)
        
        print(f"Saved {len(self.profiles)} profiles")
    
    def get(self, user_id: str) -> UserProfile:
        """Get or create profile for user."""
        if user_id not in self.profiles:
            self.profiles[user_id] = UserProfile(user_id)
        return self.profiles[user_id]
    
    def update(self, user_id: str, features: dict, hour: int = None, pc: str = None):
        """Update profile with new data point."""
        profile = self.get(user_id)
        profile.add_data_point(features, hour, pc)
        return profile
    
    def has_sufficient_data(self, user_id: str, min_points: int = 10) -> bool:
        """Check if user has enough data for reliable profiling."""
        if user_id not in self.profiles:
            return False
        return self.profiles[user_id].data_points >= min_points
    
    def get_confidence(self, user_id: str) -> float:
        """Get confidence score for user's profile."""
        if user_id not in self.profiles:
            return 0.0
        return self.profiles[user_id].get_confidence()


def build_profiles_from_dataframe(df: pd.DataFrame, store: ProfileStore = None) -> ProfileStore:
    """Build user profiles from a DataFrame."""
    if store is None:
        store = ProfileStore()
    
    # Identify feature columns (exclude non-numeric)
    feature_cols = df.select_dtypes(include=['number']).columns.tolist()
    exclude_cols = ['user', 'label', 'risk_score', 'anomaly', 'final_risk', 'time']
    feature_cols = [c for c in feature_cols if c not in exclude_cols]
    
    print(f"Building profiles from {len(df)} rows, {len(feature_cols)} features...")
    
    for user_id, group in df.groupby('user'):
        features = {}
        for col in feature_cols:
            if col in group.columns:
                features[col] = group[col].mean()
        
        store.update(user_id, features)
    
    store.save()
    return store


def load_profiles(storage_dir: str = "data") -> ProfileStore:
    """Load existing profiles."""
    store = ProfileStore(storage_dir)
    store.load()
    return store


if __name__ == "__main__":
    # Quick test
    store = ProfileStore()
    store.load()
    
    # Try building from final_features.csv if exists
    features_path = Path("data/final_features.csv")
    if features_path.exists():
        print("Building profiles from final_features.csv...")
        df = pd.read_csv(features_path)
        
        # Add user column if needed
        if 'user' not in df.columns:
            df['user'] = [f"USER_{i}" for i in range(len(df))]
        
        store = build_profiles_from_dataframe(df, store)
    
    print(f"Total profiles: {len(store.profiles)}")