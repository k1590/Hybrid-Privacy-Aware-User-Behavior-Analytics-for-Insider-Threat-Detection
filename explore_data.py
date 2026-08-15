"""explore_data.py

Authoritative feature-generation pipeline (research/production version).

Raw CERT logs
    -> preprocessing
    -> behavioral feature engineering (per user, FULL dataset, chunked)
    -> data/final_features.csv   (raw aggregates, real user IDs)
    -> results/user_daily_activity.csv (real-timestamp per-user daily table)

The old version of this script read logon.csv and email.csv with
nrows=5000, which produced a stale feature file that did NOT map to the raw
logs (verified mapping diff 5.499). This version uses the complete dataset
with chunked email processing.

Feature scaling is deliberately NOT applied here: StandardScaler is fitted
on training data only inside the ML stage (risk_engine), so no
train/test/inference scaling mismatch is possible.

Features added beyond the legacy set (each with a security justification):
    file_copies_total       - total file copies to removable media (readme 84)
    usb_connects_total      - USB device Connect events (readme 43-44)
    after_hours_file_copies - AFTER-HOURS file copies (readme 25: intended
                              to be significant)
    ext_email_count         - outgoing emails to non-dtaa.com addresses
    ext_email_bytes         - total bytes of those external emails (readme 68)
    large_email_count       - outgoing emails with size > 1,000,000 bytes
    max_daily_logons        - max logons in a single day (temporal burst)
    max_daily_file_copies   - max file copies in a single day (temporal burst)
"""

from pathlib import Path

import numpy as np
import pandas as pd

DATA_DIR = Path("data")
RESULTS_DIR = Path("results")
RESULTS_DIR.mkdir(exist_ok=True)

LARGE_EMAIL_BYTES = 1_000_000


def load_logon():
    return pd.read_csv(
        DATA_DIR / "logon.csv",
        dtype={"user": "string", "pc": "string"},
        parse_dates=["date"],
    )


def load_device():
    return pd.read_csv(
        DATA_DIR / "device.csv",
        dtype={"user": "string", "pc": "string", "activity": "string"},
        parse_dates=["date"],
    )


def load_file_copies():
    return pd.read_csv(
        DATA_DIR / "file.csv",
        dtype={"user": "string", "pc": "string"},
        parse_dates=["date"],
    )


def load_emails():
    """Stream email.csv (1.3+ GB) chunked; keep only needed columns and add
    external-email flags."""
    chunks = []
    for chunk in pd.read_csv(
        DATA_DIR / "email.csv",
        usecols=["date", "user", "to", "cc", "bcc", "size", "attachments"],
        dtype={"user": "string", "to": "string", "cc": "string",
               "bcc": "string"},
        parse_dates=["date"],
        chunksize=400_000,
    ):
        for col in ["to", "cc", "bcc"]:
            chunk[col] = chunk[col].fillna("")
        m = chunk[["to", "cc", "bcc"]]
        ext = pd.DataFrame({
            col: (~m[col].str.lower().str.endswith("@dtaa.com"))
                 & m[col].str.contains("@")
            for col in ["to", "cc", "bcc"]
        })
        chunk["has_external"] = ext.any(axis=1)
        chunk["ext_bytes"] = chunk["size"] * chunk["has_external"].astype(int)
        chunk["is_large"] = (chunk["size"] > LARGE_EMAIL_BYTES).astype(int)
        chunks.append(chunk)
    return pd.concat(chunks, ignore_index=True)


def build_features(logon, device, file_copies, emails):
    print("  aggregating logon behavior...")
    logon = logon.copy()
    logon["hour"] = logon["date"].dt.hour
    logon["after_hours"] = ((logon["hour"] < 6) | (logon["hour"] > 20)).astype(int)

    user_behavior = logon.groupby("user").agg(
        after_hours=("after_hours", "sum"),
        total_logins=("user", "count"),
    )
    user_behavior["after_hours_ratio"] = (
        user_behavior["after_hours"] / user_behavior["total_logins"]
    )

    login_counts = (
        logon.groupby("user").size().rename("login_count").to_frame()
    )
    th = login_counts["login_count"].mean() + 2 * login_counts["login_count"].std()
    login_counts["high_activity"] = (login_counts["login_count"] > th).astype(int)

    pc_usage = (
        logon.groupby("user")["pc"].nunique().rename("unique_pcs").to_frame()
    )
    pc_usage["multi_pc_flag"] = (pc_usage["unique_pcs"] > 3).astype(int)

    print("  aggregating email behavior...")
    email_counts = emails.groupby("user").size().rename("email_count").to_frame()
    eth = email_counts["email_count"].mean() + 2 * email_counts["email_count"].std()
    email_counts["email_anomaly"] = (email_counts["email_count"] > eth).astype(int)
    email_size = emails.groupby("user")["size"].mean().rename("avg_email_size")
    attachments = (
        emails.groupby("user")["attachments"].sum().rename("total_attachments")
    )
    ext_count = (
        emails.groupby("user")["has_external"].sum().rename("ext_email_count")
    )
    ext_bytes = emails.groupby("user")["ext_bytes"].sum().rename("ext_email_bytes")
    large_count = emails.groupby("user")["is_large"].sum().rename("large_email_count")

    print("  aggregating device/file activity...")
    usb = (
        device[device["activity"] == "Connect"]
        .groupby("user").size().rename("usb_connects_total")
    )
    file_counts = file_copies.groupby("user").size().rename("file_copies_total")
    fc = file_copies.copy()
    fc["hour"] = fc["date"].dt.hour
    fc["ah"] = ((fc["hour"] < 6) | (fc["hour"] > 20)).astype(int)
    ah_file = fc[fc["ah"] == 1].groupby("user").size().rename(
        "after_hours_file_copies")

    print("  aggregating temporal burst features...")
    l = logon.copy()
    l["date"] = l["date"].dt.normalize()
    max_daily_logons = (
        l.groupby(["user", "date"]).size()
        .groupby("user").max().rename("max_daily_logons")
    )
    f = file_copies.copy()
    f["date"] = f["date"].dt.normalize()
    max_daily_file_copies = (
        f.groupby(["user", "date"]).size()
        .groupby("user").max().rename("max_daily_file_copies")
    )

    features = (
        user_behavior
        .join(login_counts, how="outer")
        .join(pc_usage, how="outer")
        .join(email_counts, how="outer")
        .join(email_size, how="outer")
        .join(attachments, how="outer")
        .join(ext_count, how="outer")
        .join(ext_bytes, how="outer")
        .join(large_count, how="outer")
        .join(usb, how="outer")
        .join(file_counts, how="outer")
        .join(ah_file, how="outer")
        .join(max_daily_logons, how="outer")
        .join(max_daily_file_copies, how="outer")
        .fillna(0)
        .reset_index()
    )
    return features


def build_daily_activity(logon, device, file_copies, emails):
    """Per-user daily table with real timestamps (timeline / drift / temporal
    profiling source)."""
    print("  building user x day activity table...")
    l = logon.copy()
    l["date"] = l["date"].dt.normalize()
    l["hour"] = logon["date"].dt.hour
    l["ah"] = ((l["hour"] < 6) | (l["hour"] > 20)).astype(int)
    l_agg = l.groupby(["user", "date"]).agg(
        logons=("user", "count"),
        after_hours_logons=("ah", "sum"),
        unique_pcs=("pc", "nunique"),
    ).reset_index()

    d = device[device["activity"] == "Connect"].copy()
    d["date"] = d["date"].dt.normalize()
    d_agg = d.groupby(["user", "date"]).size().rename("usb_connects").reset_index()

    f = file_copies.copy()
    f["date"] = f["date"].dt.normalize()
    f_agg = f.groupby(["user", "date"]).size().rename("file_copies").reset_index()

    e = emails[["user", "date", "ext_bytes"]].copy()
    e["date"] = e["date"].dt.normalize()
    e_agg = e.groupby(["user", "date"]).agg(
        emails=("ext_bytes", "size"),
        email_bytes=("ext_bytes", "sum"),
    ).reset_index()

    daily = (
        l_agg
        .merge(d_agg, on=["user", "date"], how="outer")
        .merge(f_agg, on=["user", "date"], how="outer")
        .merge(e_agg, on=["user", "date"], how="outer")
    )
    daily = daily.fillna(0)
    daily[["logons", "after_hours_logons", "usb_connects", "file_copies",
           "emails", "email_bytes"]] = daily[
        ["logons", "after_hours_logons", "usb_connects", "file_copies",
         "emails", "email_bytes"]].astype(int)
    daily["unique_pcs"] = daily["unique_pcs"].astype(int)
    return daily.sort_values(["user", "date"]).reset_index(drop=True)


def main():
    print("=" * 60)
    print("FEATURE ENGINEERING (full dataset, chunked)")
    print("=" * 60)

    print("[1/4] Loading raw logs...")
    logon = load_logon()
    device = load_device()
    file_copies = load_file_copies()
    emails = load_emails()
    print(f"  logon {len(logon)} | device {len(device)} "
          f"| file {len(file_copies)} | email {len(emails)}")

    print("[2/4] Building per-user features...")
    features = build_features(logon, device, file_copies, emails)
    print(f"  {len(features)} users, {len(features.columns) - 1} features")

    print("[3/4] Building user x day activity table...")
    daily = build_daily_activity(logon, device, file_copies, emails)
    print(f"  {len(daily)} user-day rows")

    print("[4/4] Saving outputs...")
    features.to_csv(DATA_DIR / "final_features.csv", index=False)
    daily.to_csv(RESULTS_DIR / "user_daily_activity.csv", index=False)
    print(f"  data/final_features.csv            ({len(features)} rows)")
    print(f"  results/user_daily_activity.csv    ({len(daily)} rows)")
    print("DONE")


if __name__ == "__main__":
    main()
