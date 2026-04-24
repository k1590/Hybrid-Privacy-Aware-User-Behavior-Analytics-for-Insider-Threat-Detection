import pandas as pd
import time
import os
from pathlib import Path
from user_profiles import load_profiles, ProfileStore

print("Real-Time Insider Threat Detection with User Profiles")
print("=" * 50)

# Load existing profiles
profile_store = load_profiles("data")
print(f"Loaded {len(profile_store.profiles)} user profiles\n")

# Feature columns to monitor
feature_cols = ['after_hours', 'logins', 'unique_pcs']

def process_chunk(chunk, profile_store):
    """Process a chunk of data with profile-based anomaly detection."""
    
    # Extract features from chunk
    chunk['date'] = pd.to_datetime(chunk['date'])
    chunk['hour'] = chunk['date'].dt.hour
    
    # After-hours flag
    chunk['after_hours'] = chunk['hour'].apply(lambda x: 1 if x < 6 or x > 20 else 0)
    
    # Aggregate per user
    user_activity = chunk.groupby('user').agg({
        'after_hours': 'sum',
        'id': 'count',
        'pc': 'nunique'
    }).rename(columns={
        'id': 'logins',
        'pc': 'unique_pcs'
    })
    
    # Process each user
    results = []
    for user_id, row in user_activity.iterrows():
        features = {
            'after_hours': row['after_hours'],
            'logins': row['logins'],
            'unique_pcs': row['unique_pcs']
        }
        
        # Get user's typical hours (if profile exists)
        typical_hours = []
        if user_id in profile_store.profiles:
            profile = profile_store.profiles[user_id]
            typical_hours = profile.typical_hours
            confidence = profile.get_confidence()
        else:
            confidence = 0.0
        
        # Check for anomalies
        risk_score = row['after_hours'] * 2 + row['logins']
        
        # Profile-based check
        profile_anomaly = 0
        if confidence >= 0.3:
            # Check if current hour is unusual for this user
            current_hour = chunk[chunk['user'] == user_id]['hour'].iloc[0] if not chunk[chunk['user'] == user_id].empty else 12
            if current_hour not in typical_hours and len(typical_hours) > 0:
                profile_anomaly = 1
                risk_score += 1  # Adding weight for profile anomaly
        
        # Check multi-PC usage
        if row['unique_pcs'] > 3:
            risk_score += 2
        
        # Update profile incrementally
        profile_store.update(user_id, features)
        
        results.append({
            'user': user_id,
            'logins': row['logins'],
            'after_hours': row['after_hours'],
            'unique_pcs': row['unique_pcs'],
            'risk_score': risk_score,
            'profile_anomaly': profile_anomaly,
            'confidence': confidence if confidence > 0 else 'new'
        })
    
    return pd.DataFrame(results), user_activity


def run_realtime(chunksize=100, sleep_time=2):
    """Run real-time monitoring loop."""
    
    logon_path = Path("data/logon.csv")
    if not logon_path.exists():
        print("ERROR: logon.csv not found in data/")
        return
    
    print(f"Streaming from {logon_path}...")
    print(f"Chunksize: {chunksize}, Sleep: {sleep_time}s\n")
    
    chunk_count = 0
    alert_count = 0
    
    try:
        for chunk in pd.read_csv(logon_path, chunksize=chunksize):
            chunk_count += 1
            
            results, user_activity = process_chunk(chunk, profile_store)
            
            # Check for risky users
            risky = results[results['risk_score'] > 5]
            
            if not risky.empty:
                alert_count += 1
                print(f"\n*** ALERT (Batch {chunk_count}): {len(risky)} suspicious users ***")
                for _, r in risky.head(3).iterrows():
                    print(f"  {r['user']}: risk={r['risk_score']}, profile={r['confidence']}")
            else:
                print(f"Batch {chunk_count}: No alerts ({len(results)} users processed)")
            
            # Sleep to simulate real-time
            time.sleep(sleep_time)
            
    except KeyboardInterrupt:
        print("\nStopping real-time monitoring...")
    except Exception as e:
        print(f"Error: {e}")
    
    # Save updated profiles
    profile_store.save()
    print(f"\nProcessed {chunk_count} batches, {alert_count} alerts")
    print(f"Updated {len(profile_store.profiles)} profiles")


def quick_test():
    """Quick test with sample data."""
    print("Running quick test...\n")
    
    # Create sample data
    sample_data = pd.DataFrame({
        'user': ['USER_1'] * 5 + ['USER_2'] * 5,
        'id': range(10),
        'pc': ['PC1', 'PC1', 'PC2', 'PC3', 'PC1'] * 2,
        'date': pd.date_range('2024-01-01', periods=10, freq='H')
    })
    
    results, activity = process_chunk(sample_data, profile_store)
    print("Sample results:")
    print(results)
    print("\nUser activity:")
    print(activity)


if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        quick_test()
    else:
        run_realtime()