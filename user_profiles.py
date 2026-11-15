import pandas as pd
import json
import os
import re
from pathlib import Path
from datetime import datetime, time as dt_time

SHIFT_PRESETS = {
    "day": ("06:00", "14:00"),
    "evening": ("14:00", "22:00"),
    "night": ("22:00", "06:00"),
}
SHIFT_LABELS = {
    "unconfigured": "Not configured",
    "day": "Day shift",
    "evening": "Evening shift",
    "night": "Night shift",
    "custom": "Custom shift",
}
PROFILE_ESTABLISHED_DAYS = 30


def _normalise_clock(value) -> dt_time:
    """Parse HH:MM (or HH:MM:SS) into a minute-precision time."""
    if isinstance(value, dt_time):
        return value.replace(second=0, microsecond=0)
    if value is None:
        raise ValueError("Shift start and end times are required")
    text = str(value).strip()
    match = re.fullmatch(r"(\d{1,2}):(\d{2})(?::\d{2})?", text)
    if not match:
        raise ValueError(f"Invalid time '{value}'; expected HH:MM")
    hour, minute = int(match.group(1)), int(match.group(2))
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"Invalid time '{value}'; expected HH:MM")
    return dt_time(hour, minute)


def _format_clock(value) -> str:
    try:
        return _normalise_clock(value).strftime("%H:%M")
    except (TypeError, ValueError):
        return ""


class UserProfile:
    """User-specific behavioral profile for anomaly detection."""
    
    def __init__(self, user_id: str):
        self.user_id = user_id
        self.baseline_features = {}  # {feature: {'mean': float, 'std': float}}
        self.typical_hours = []      # List of hours user typically logs in
        self.typical_pcs = []         # List of PCs user typically uses
        self.activity_history = []    # Recent activity for incremental updates
        self.data_points = 0       # Number of data points seen
        self.shift_type = "unconfigured"
        self.shift_start = None
        self.shift_end = None
        self.shift_updated_at = None
        self.created_at = datetime.now().isoformat()
        self.updated_at = datetime.now().isoformat()

    @property
    def profile_status(self) -> str:
        """Coarse profile maturity, based only on the observed days."""
        return ("Established" if self.data_points >= PROFILE_ESTABLISHED_DAYS
                else "Learning")

    def _apply_shift_fields(self, shift_type, start, end):
        """Validate and assign shift fields without changing timestamps."""
        stype = str(shift_type or "unconfigured").strip().lower()
        if stype == "unconfigured":
            self.shift_type = "unconfigured"
            self.shift_start = None
            self.shift_end = None
            return
        if stype not in SHIFT_LABELS or stype == "unconfigured":
            raise ValueError(f"Unsupported shift type '{shift_type}'")
        if stype == "custom":
            if start is None or end is None:
                raise ValueError("Custom shifts require start and end times")
        else:
            preset_start, preset_end = SHIFT_PRESETS[stype]
            start = start if start is not None else preset_start
            end = end if end is not None else preset_end
        start_time = _normalise_clock(start)
        end_time = _normalise_clock(end)
        if start_time == end_time:
            raise ValueError("Shift start and end times must differ")
        self.shift_type = stype
        self.shift_start = _format_clock(start_time)
        self.shift_end = _format_clock(end_time)

    def set_shift(self, shift_type, start=None, end=None):
        """Set a validated shift; raises ValueError for invalid input."""
        self._apply_shift_fields(shift_type, start, end)
        now = datetime.now().isoformat()
        self.shift_updated_at = now
        self.updated_at = now
        return self

    def clear_shift(self):
        """Remove the configured shift while keeping the profile intact."""
        self.shift_type = "unconfigured"
        self.shift_start = None
        self.shift_end = None
        self.shift_updated_at = datetime.now().isoformat()
        self.updated_at = self.shift_updated_at
        return self

    def has_configured_shift(self) -> bool:
        return (self.shift_type in SHIFT_LABELS
                and self.shift_type != "unconfigured"
                and bool(self.shift_start) and bool(self.shift_end))

    def get_shift_window(self):
        """Return (start_time, end_time) or None when unconfigured/invalid."""
        if not self.has_configured_shift():
            return None
        try:
            start = _normalise_clock(self.shift_start)
            end = _normalise_clock(self.shift_end)
        except ValueError:
            return None
        if start == end:
            return None
        return start, end

    def shift_label(self) -> str:
        return SHIFT_LABELS.get(self.shift_type, "Not configured")

    def is_within_shift(self, moment) -> bool:
        """Whether a datetime/time falls inside the configured shift."""
        window = self.get_shift_window()
        if window is None:
            return False
        if isinstance(moment, str):
            moment = pd.Timestamp(moment)
        if isinstance(moment, dt_time):
            minutes = moment.hour * 60 + moment.minute
        elif hasattr(moment, "hour") and hasattr(moment, "minute"):
            minutes = int(moment.hour) * 60 + int(moment.minute)
        else:
            raise ValueError("moment must be a datetime, time, or timestamp")
        start = window[0].hour * 60 + window[0].minute
        end = window[1].hour * 60 + window[1].minute
        if start < end:
            return start <= minutes < end
        return minutes >= start or minutes < end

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
            'profile_status': self.profile_status,
            'shift_type': self.shift_type,
            'shift_start': self.shift_start,
            'shift_end': self.shift_end,
            'shift_updated_at': self.shift_updated_at,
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
        shift_type = data.get('shift_type', 'unconfigured')
        shift_start = data.get('shift_start')
        shift_end = data.get('shift_end')
        try:
            profile._apply_shift_fields(shift_type, shift_start, shift_end)
            if profile.has_configured_shift():
                profile.shift_updated_at = data.get('shift_updated_at')
        except (TypeError, ValueError):
            # Backward-compatible safe fallback for malformed stored shifts.
            profile.shift_type = "unconfigured"
            profile.shift_start = None
            profile.shift_end = None
            profile.shift_updated_at = None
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
        """Save profiles to storage (atomic JSON + flattened CSV)."""
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        data = {user_id: profile.to_dict() for user_id, profile in self.profiles.items()}
        
        # Save JSON atomically so an interrupted write cannot corrupt profiles.
        tmp_path = self.json_path.with_name(self.json_path.name + ".tmp")
        tmp_path.write_text(json.dumps(data, indent=2), encoding='utf-8')
        os.replace(tmp_path, self.json_path)
        
        # Save CSV (flattened for inspection); existing columns are preserved.
        rows = []
        for user_id, profile in self.profiles.items():
            row = {
                'user_id': user_id,
                'data_points': profile.data_points,
                'profile_status': profile.profile_status,
                'shift_type': profile.shift_type,
                'shift_start': profile.shift_start,
                'shift_end': profile.shift_end,
                'shift_updated_at': profile.shift_updated_at,
                'typical_hours': ','.join(str(h) for h in profile.typical_hours),
                'typical_pcs': '|'.join(str(p) for p in profile.typical_pcs),
            }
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


def build_login_patterns(logon, store=None, activity="Logon",
                         max_hours=6, max_pcs=10, save=True):
    """Populate typical login hours/PCs from actual logon events.

    This function only records observed values from the source data. It does
    not infer a shift schedule and does not alter existing shift fields.
    """
    if store is None:
        store = ProfileStore("data")
    if logon is None or logon.empty:
        return store

    events = logon.copy()
    if "activity" in events.columns:
        events = events[events["activity"].astype(str) == str(activity)]
    if "user" not in events.columns or events.empty:
        return store
    events["user"] = events["user"].astype(str)
    if "date" in events.columns:
        events["date"] = pd.to_datetime(events["date"], errors="coerce")
        events = events.dropna(subset=["date"])

    for uid, group in events.groupby("user"):
        profile = store.get(uid)
        if "date" in group.columns and not group.empty:
            hours = group["date"].dt.hour.value_counts().head(max_hours)
            profile.typical_hours = [int(hour) for hour in hours.index]
        if "pc" in group.columns:
            pcs = group["pc"].dropna().astype(str)
            pcs = pcs[pcs.str.strip() != ""].value_counts().head(max_pcs)
            profile.typical_pcs = [str(pc) for pc in pcs.index]
        profile.updated_at = datetime.now().isoformat()

    if save:
        store.save()
    return store


TEMPORAL_FEATURES = [
    "logons", "after_hours_logons", "unique_pcs",
    "usb_connects", "file_copies", "emails", "email_bytes",
]


def build_temporal_profiles(daily, baseline_days=30, recent_days=7,
                            feature_cols=None, store=None):
    """Build temporal user baselines from the user x day activity table.

    Concept (user's requirement 12):
        user historical activity (30-day window) -> personal baseline
        recent activity (last 7 days)             -> current observation
        deviation from personal baseline          -> profile anomaly score

    Each baseline feature stores {mean, std, count} of the user's DAILY rate
    measured over the historical window (days older than `recent_days`, up to
    `baseline_days` back). Confidence is driven by the number of historical
    days, NOT by one aggregated row.

    Returns a dict {user_id: UserProfile} with temporal baselines.
    """
    if store is None:
        store = ProfileStore()
    feature_cols = feature_cols or TEMPORAL_FEATURES

    daily = daily.copy()
    daily["user"] = daily["user"].astype(str)
    for uid, group in daily.groupby("user"):
        group = group.sort_values("date")
        end = group["date"].max()
        cutoff = end - pd.Timedelta(days=recent_days)
        hist = group[group["date"] <= cutoff]
        hist = hist[hist["date"] > end - pd.Timedelta(days=baseline_days)]
        if len(hist) < 5:
            continue
        profile = store.get(uid)
        profile.data_points = len(hist)
        for col in feature_cols:
            if col not in hist.columns:
                continue
            vals = hist[col].astype(float)
            if vals.std() < 1e-9:
                continue
            profile.baseline_features[col] = {
                "mean": float(vals.mean()),
                "std": float(max(vals.std(), 0.001)),
                "count": len(vals),
            }
        profile.updated_at = datetime.now().isoformat()
    store.save()
    return store


def recent_vs_baseline(profile, recent_vals: dict, threshold: float = 2.0):
    """Z-score of recent daily rates against the profile's historical
    baseline. Returns (max_z, anomalies {feature: z})."""
    max_z = 0.0
    anomalies = {}
    for col, value in recent_vals.items():
        bf = profile.baseline_features.get(col)
        if bf is None or bf["std"] <= 1e-9:
            continue
        z = (float(value) - bf["mean"]) / bf["std"]
        if abs(z) > max_z:
            max_z = abs(z)
        if abs(z) > threshold:
            anomalies[col] = round(z, 2)
    return max_z, anomalies


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "--enrich-login-patterns":
        store = ProfileStore("data")
        store.load()
        logon_path = Path("data/logon.csv")
        if logon_path.exists():
            logon = pd.read_csv(
                logon_path, usecols=["date", "user", "pc", "activity"],
                parse_dates=["date"])
            build_login_patterns(logon, store)
            print(f"Enriched login patterns for {len(store.profiles)} profiles")
        else:
            print("data/logon.csv not found; no pattern enrichment performed")
    else:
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