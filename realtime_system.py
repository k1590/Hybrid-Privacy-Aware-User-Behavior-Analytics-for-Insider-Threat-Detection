"""realtime_system.py

Simulated streaming monitor.

IMPORTANT (research integrity): this is a DEMONSTRATION of the streaming
loop, not full model inference. The full 19-feature ML model requires
email/device/file aggregates that are not available from a logon.csv
chunk, so per-chunk inference only uses:
  - temporal profile deviation (recent chunk vs user's 30-day baseline)
  - after-hours ratio, multi-PC usage
and clearly reports that full ML inference is NOT applied per chunk.

Run:  python realtime_system.py           (streams logon.csv)
      python realtime_system.py test      (quick test on sample data)
"""

import sys
import time
from pathlib import Path

import pandas as pd

from risk_engine import generate_alert
from user_profiles import ProfileStore, recent_vs_baseline

print("Real-Time Insider Threat Detection with User Profiles")
print("(simulated streaming demo -- see module docstring for limitations)")
print("=" * 50)

profiles = ProfileStore("data")
profiles.load()
print(f"Loaded {len(profiles.profiles)} user profiles")


def _events_per_day():
    """Dataset-wide mean logon events per day (from the daily table)."""
    try:
        daily = pd.read_csv("results/user_daily_activity.csv",
                            parse_dates=["date"])
        return daily["logons"].sum() / daily["date"].nunique()
    except Exception:
        return 1706.0


def process_chunk(chunk, profiles, scale=1.0):
    """Process a chunk of raw logon events using the shared profile engine.

    scale converts chunk counts to per-day-equivalent units so they can be
    compared against the per-day temporal baselines:
        scale = chunk_size / events_per_day  (dataset-wide)
    """
    chunk["date"] = pd.to_datetime(chunk["date"])
    chunk["hour"] = chunk["date"].dt.hour
    chunk["after_hours"] = ((chunk["hour"] < 6) | (chunk["hour"] > 20)).astype(int)

    user_activity = chunk.groupby("user").agg(
        logins=("id", "count"),
        after_hours_logons=("after_hours", "sum"),
        unique_pcs=("pc", "nunique"),
    )

    results = []
    for user_id, row in user_activity.iterrows():
        user_id = str(user_id)
        prof = profiles.get(user_id)
        if prof is None or len(prof.baseline_features) == 0:
            profile_anomaly, details = 0.0, {}
        else:
            recent_vals = {
                "logons": row["logins"] / scale,
                "after_hours_logons": row["after_hours_logons"] / scale,
                "unique_pcs": row["unique_pcs"],
            }
            profile_anomaly, details = recent_vs_baseline(prof, recent_vals)

        # shared-engine-style display categories (chunk-level proxy score)
        chunk_risk = (
            row["after_hours_logons"] * 2
            + row["logins"] * 0.5
            + profile_anomaly * 3
            + (2 if row["unique_pcs"] > 3 else 0)
        )
        # Alert only when BOTH a temporal deviation AND an interpretable
        # indicator agree -- avoids unit-scale false alarms (see module
        # docstring: chunk counts are converted to day-equivalents).
        high = (
            profile_anomaly > 4
            and (row["after_hours_logons"] >= 2 or row["unique_pcs"] > 3)
        )
        final_risk = "high" if high else (
            "medium" if chunk_risk >= 15 else "low")
        alert = generate_alert("high") if high else ""

        results.append({
            "user": user_id,
            "logins": int(row["logins"]),
            "after_hours": int(row["after_hours_logons"]),
            "unique_pcs": int(row["unique_pcs"]),
            "chunk_risk": chunk_risk,
            "final_risk": final_risk,
            "profile_anomaly": profile_anomaly,
            "anomalous_features": details,
            "alert": alert if final_risk == "high" else "",
        })
    return pd.DataFrame(results)


def run_realtime(chunksize=100, sleep_time=0.01):
    """Run the simulated streaming loop over logon.csv.

    logon.csv is sorted by USER, not chronologically, so the raw file order
    is not a real-time feed. We reconstruct the chronological stream
    (sort by date) and then batch it -- this mirrors how the system would
    consume a live event feed.
    """
    logon_path = Path("data/logon.csv")
    if not logon_path.exists():
        print("ERROR: logon.csv not found in data/")
        return

    print(f"Streaming from {logon_path} (reconstructed chronological "
          f"stream)...")
    print(f"Chunksize: {chunksize}, Sleep: {sleep_time}s\n")

    epd = _events_per_day()
    scale = max(chunksize / epd, 1e-6)
    print(f"events/day (dataset-wide): {epd:.0f} | chunk scale: {scale:.4f}")

    print("Reconstructing chronological stream (simulated live feed)...")
    events = pd.read_csv(
        logon_path, usecols=["id", "date", "user", "pc"],
        parse_dates=["date"]).sort_values("date")
    print(f"stream events: {len(events)} | first: {events['date'].min()} | "
          f"last: {events['date'].max()}\n")

    chunk_count = 0
    alert_count = 0

    try:
        for start in range(0, len(events), chunksize):
            chunk = events.iloc[start:start + chunksize]
            chunk_count += 1
            results = process_chunk(chunk, profiles, scale=scale)

            risky = results[results["final_risk"] == "high"]
            if not risky.empty:
                alert_count += 1
                print(f"\n*** ALERT (Batch {chunk_count}): "
                      f"{len(risky)} suspicious users ***")
                for _, r in risky.head(3).iterrows():
                    print(f"  {r['user']}: chunk_risk={r['chunk_risk']:.1f}, "
                          f"profile_z={r['profile_anomaly']:.2f}, "
                          f"features={r['anomalous_features']}")
            elif chunk_count % 50 == 0 or chunk_count == 1:
                print(f"Batch {chunk_count}: no alerts "
                      f"({len(results)} users processed)")

            time.sleep(sleep_time)
            if chunk_count >= 500:
                print("\nStopping after 500 batches (demo cap).")
                break
    except KeyboardInterrupt:
        print("\nStopping real-time monitoring...")
    except Exception as e:
        print(f"Error: {e}")

    print(f"\nProcessed {chunk_count} batches, {alert_count} alert batches")


def quick_test():
    """Quick test with sample data."""
    print("Running quick test...\n")
    sample_data = pd.DataFrame({
        "user": ["AAE0190"] * 5 + ["BSS0369"] * 5,
        "id": range(10),
        "pc": ["PC1", "PC1", "PC2", "PC3", "PC1"] * 2,
        "date": pd.date_range("2010-01-02", periods=10, freq="h")
    })
    results = process_chunk(sample_data, profiles, scale=1.0)
    print("Sample results:")
    print(results.to_string())


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        quick_test()
    else:
        run_realtime()
