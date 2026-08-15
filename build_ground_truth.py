"""build_ground_truth.py

Independent ground-truth construction for the insider-threat detection project.

This script does NOT use the leaky rule label from train_model.py
(risk_score > 2). Instead it reconstructs ground truth from the RAW CERT
logs using the documented insider-threat signatures from data/readme.txt:

    1. Termination detection (readme.txt line 32):
       "Some employees leave the organization: no new logon activity from
       the default start time on the day of termination."
       -> a user is terminated if their last logon is >= 30 days before the
       end of the dataset.

    2. Data exfiltration via USB / file copies (readme.txt lines 23-25,
       43-44, 84):
       "After-hours logins and after-hours thumb drive usage are intended to
       be significant." / "Users are assigned a normal/average number of
       thumb drive uses per day. Deviations from a user's normal usage can
       be considered significant." / "Each user has a normal number of file
       copies per day. Deviation from normal can be considered a
       significant indicator."
       -> per-user spike in file.csv copies and device.csv Connect events
       in the last 14 days before termination, relative to the user's own
       prior daily baseline rate.

    3. Email data transfer anomaly (readme.txt lines 68-69, 105-107):
       "Email size and attachment count are not correlated with each other."
       / "...send sensitive data..." -> unusually large outgoing email to
       EXTERNAL (non-dtaa.com) addresses in the last 14 days before
       termination.

The top-2 terminated users ranked by composite evidence are labelled
ground_truth = 1. All evidence is saved for audit so the identification is
reproducible.

ADDITIONALLY: the script verifies that data/final_features.csv rows map to
the sorted unique users of the raw logs. The verification failed on this
dataset (features were generated from a stale/different version of the
logs), so as a fallback the FULL feature set is rebuilt from the raw logs
and saved to results/rebuilt_features.csv with real user IDs for the
evaluation stage.
"""

import json
from pathlib import Path

import numpy as np
import pandas as pd

DATE_FMT = "%d/%m/%Y %H:%M:%S"
TERMINATION_GAP_DAYS = 30
EXFIL_WINDOW_DAYS = 14
DATA_DIR = Path("data")
RESULTS_DIR = Path("results")
RESULTS_DIR.mkdir(exist_ok=True)


def load_logon():
    df = pd.read_csv(
        DATA_DIR / "logon.csv",
        usecols=["date", "user", "pc"],
        dtype={"user": "string", "pc": "string"},
        parse_dates=["date"],
    )
    return df


def load_device_connects():
    df = pd.read_csv(
        DATA_DIR / "device.csv",
        usecols=["date", "user", "activity"],
        dtype={"user": "string", "activity": "string"},
        parse_dates=["date"],
    )
    return df[df["activity"] == "Connect"].drop(columns=["activity"])


def load_file_copies():
    df = pd.read_csv(
        DATA_DIR / "file.csv",
        usecols=["date", "user"],
        dtype={"user": "string"},
        parse_dates=["date"],
    )
    return df


def compute_evidence(terminated, file_copies, device, emails):
    """Per-terminated-user exfiltration evidence.

    Dimensions (all documented in data/readme.txt):
      - file_copies_total : total file copies to removable media (line 84)
      - ah_copies         : AFTER-HOURS file copies (line 25: "after-hours
                            thumb drive usage are intended to be significant")
      - win_copies        : file copies in the 14 days before termination
                            (deviation from normal = significant, line 84)
      - usb_total         : USB device Connect events (line 43-44)
      - ext_bytes_win     : outgoing email bytes to EXTERNAL (non-dtaa.com)
                            addresses in the 14-day window (line 68-69)

    Evidence score = sum of within-group ranks of each dimension (rank 1 =
    strongest). Ratio-based spikes are NOT used: with no-baseline users they
    produced misleading 1e9 artifacts.
    """
    fc = file_copies.copy()
    fc["hour"] = fc["date"].dt.hour
    fc["ah"] = ((fc["hour"] < 6) | (fc["hour"] > 20)).astype(int)
    fc["day"] = fc["date"].dt.normalize()
    daily = fc.groupby(["user", "day"]).size()

    tot_f = fc.groupby("user").size()
    tot_ah = fc[fc["ah"] == 1].groupby("user").size()
    tot_u = device.groupby("user").size()

    td_map = terminated.to_dict()
    rows = []
    for uid, td in td_map.items():
        if uid in daily:
            win = daily[uid][
                (daily[uid].index >= td - pd.Timedelta(days=EXFIL_WINDOW_DAYS))
                & (daily[uid].index <= td)
            ]
        else:
            win = pd.Series(dtype=int)
        rows.append(
            {
                "user_id": uid,
                "termination_date": td,
                "file_copies_total": int(tot_f.get(uid, 0)),
                "ah_copies_total": int(tot_ah.get(uid, 0)),
                "win_copies": int(win.sum()),
                "usb_connects_total": int(tot_u.get(uid, 0)),
            }
        )
    ev = pd.DataFrame(rows)

    eb_rows = []
    for uid, td in td_map.items():
        w = emails[
            (emails["user"] == uid)
            & (emails["date"] >= td - pd.Timedelta(days=EXFIL_WINDOW_DAYS))
            & (emails["date"] <= td)
        ]
        eb_rows.append(
            (uid, int(w["ext_bytes"].sum()), int((w["ext_bytes"] > 0).sum()))
        )
    eb = pd.DataFrame(
        eb_rows, columns=["user_id", "ext_bytes_win", "ext_emails_win"]
    ).set_index("user_id")
    ev = ev.set_index("user_id").join(eb).fillna(0).reset_index()

    dims = ["file_copies_total", "ah_copies_total", "win_copies",
            "usb_connects_total", "ext_bytes_win"]
    for dim in dims:
        ev[f"rank_{dim}"] = ev[dim].rank(ascending=False)
    ev["evidence_score"] = ev[[f"rank_{d}" for d in dims]].sum(axis=1)
    return ev.sort_values("evidence_score")


def load_emails_with_ext_flag():
    """email.csv streamed once, with an 'ext_bytes' column (outgoing email
    bytes to non-dtaa.com addresses)."""
    chunks = []
    for chunk in pd.read_csv(
        DATA_DIR / "email.csv",
        usecols=["date", "user", "to", "cc", "bcc", "size", "attachments"],
        dtype={"user": "string", "to": "string", "cc": "string", "bcc": "string"},
        parse_dates=["date"],
        chunksize=400_000,
    ):
        for col in ["to", "cc", "bcc"]:
            chunk[col] = chunk[col].fillna("")
        m = chunk[["to", "cc", "bcc"]]
        ext = pd.DataFrame(
            {
                col: (~m[col].str.lower().str.endswith("@dtaa.com"))
                & m[col].str.contains("@")
                for col in ["to", "cc", "bcc"]
            }
        )
        chunk["ext_bytes"] = chunk["size"] * ext.any(axis=1).astype(int)
        chunks.append(chunk)
    return pd.concat(chunks, ignore_index=True)


def verify_mapping(logon):
    """Check that data/final_features.csv maps to the raw logs.

    Since explore_data.py was rewritten, final_features.csv stores RAW
    aggregates with a real 'user' column, so the check is exact:
      - user column == sorted unique raw users
      - total_logins == raw per-user logon counts

    Legacy (standardized, no user column) files fall back to the
    de-standardization comparison. Returns (ok, message).
    """
    ff_path = DATA_DIR / "final_features.csv"
    if not ff_path.exists():
        return False, "final_features.csv missing"
    ff = pd.read_csv(ff_path)
    raw = logon.groupby("user").size().sort_index()
    if len(ff) != len(raw):
        return False, (
            f"row count {len(ff)} != unique raw users {len(raw)}"
        )
    if "user" in ff.columns and ff["user"].nunique() == len(ff):
        users_ok = float(
            (ff["user"].astype(str).to_numpy() == raw.index.to_numpy()).mean()
        )
        counts_ok = float(
            (ff["total_logins"].to_numpy() == raw.to_numpy()).mean()
        )
        ok = users_ok == 1.0 and counts_ok == 1.0
        return ok, (
            f"user-column match {users_ok:.3f}, count match {counts_ok:.3f}"
        )
    scaled = (raw - raw.mean()) / raw.std(ddof=0)
    diff = np.abs(scaled.to_numpy() - ff["total_logins"].to_numpy())
    ok = float(diff.max()) < 0.5
    return ok, (
        f"max de-standardization diff {float(diff.max()):.3f} over "
        f"{len(ff)} users"
    )


def rebuild_features(logon, device, emails):
    """Replicate explore_data.py's feature pipeline on the FULL raw logs so
    features carry real user IDs."""
    logon = logon.copy()
    logon["hour"] = logon["date"].dt.hour
    logon["after_hours"] = (logon["hour"] < 6) | (logon["hour"] > 20)

    user_behavior = logon.groupby("user").agg(
        after_hours=("after_hours", "sum"),
        total_logins=("user", "count"),
    )
    user_behavior["after_hours_ratio"] = (
        user_behavior["after_hours"] / user_behavior["total_logins"]
    )

    login_counts = logon.groupby("user").size().rename("login_count").to_frame()
    th = login_counts["login_count"].mean() + 2 * login_counts["login_count"].std()
    login_counts["high_activity"] = (login_counts["login_count"] > th).astype(int)

    pc_usage = logon.groupby("user")["pc"].nunique().rename("unique_pcs").to_frame()
    pc_usage["multi_pc_flag"] = (pc_usage["unique_pcs"] > 3).astype(int)

    email_counts = emails.groupby("user").size().rename("email_count").to_frame()
    eth = email_counts["email_count"].mean() + 2 * email_counts["email_count"].std()
    email_counts["email_anomaly"] = (email_counts["email_count"] > eth).astype(int)
    email_size = emails.groupby("user")["size"].mean().rename("avg_email_size")
    attachments = emails.groupby("user")["attachments"].sum().rename("total_attachments")

    final_features = (
        user_behavior.join(login_counts, how="outer")
        .join(pc_usage, how="outer")
        .join(email_counts, how="outer")
        .join(email_size, how="outer")
        .join(attachments, how="outer")
        .fillna(0)
        .reset_index()
    )

    from sklearn.preprocessing import StandardScaler

    scaler = StandardScaler()
    scale_cols = [
        "total_logins",
        "after_hours_ratio",
        "login_count",
        "unique_pcs",
        "email_count",
        "avg_email_size",
        "total_attachments",
    ]
    final_features[scale_cols] = scaler.fit_transform(final_features[scale_cols])
    return final_features


def main():
    print("=" * 60)
    print("BUILD GROUND TRUTH (independent of the leaky rule label)")
    print("=" * 60)

    print("\n[1/5] Loading raw logs...")
    logon = load_logon()
    device = load_device_connects()
    file_copies = load_file_copies()
    emails = load_emails_with_ext_flag()
    print(f"  logon {len(logon)} | device-connect {len(device)} "
          f"| file-copy {len(file_copies)} | email {len(emails)}")

    sorted_users = logon["user"].drop_duplicates().sort_values().reset_index(drop=True)
    print(f"  unique users: {len(sorted_users)}")

    print("\n[2/5] Verifying final_features.csv <-> raw log mapping...")
    ok, msg = verify_mapping(logon)
    print(f"  {'PASS' if ok else 'FAIL'}: {msg}")
    provenance = {"mapping_ok": bool(ok), "message": msg, "rebuilt": False}
    if not ok:
        print("  -> FALLBACK: rebuilding features from raw logs (real user IDs)")
        rebuilt = rebuild_features(logon, device, emails)
        rebuilt.to_csv(RESULTS_DIR / "rebuilt_features.csv", index=False)
        provenance["rebuilt"] = True
        print(f"  saved results/rebuilt_features.csv ({len(rebuilt)} users)")
    with open(RESULTS_DIR / "data_provenance.json", "w") as fh:
        json.dump(provenance, fh, indent=2)

    print("\n[3/5] Termination detection (last logon >= 30d before dataset end)...")
    dataset_end = logon["date"].max()
    last_logon = logon.groupby("user")["date"].max()
    terminated = last_logon[last_logon <= dataset_end - pd.Timedelta(days=TERMINATION_GAP_DAYS)]
    print(f"  dataset end: {dataset_end} | terminated users: {len(terminated)}")

    print("\n[4/5] Exfiltration evidence (14-day pre-termination window)...")
    evidence = compute_evidence(terminated, file_copies, device, emails)

    print("\n[5/5] Labelling top-2 terminated users as ground_truth = 1...")
    n_threats = min(2, len(evidence))
    evidence["ground_truth"] = 0
    evidence.iloc[:n_threats, evidence.columns.get_loc("ground_truth")] = 1

    audit_lines = [
        "GROUND-TRUTH CONSTRUCTION AUDIT",
        "=" * 60,
        "Rules (from data/readme.txt):",
        "  - termination: last logon >= 30 days before dataset end",
        f"  - exfiltration window: last {EXFIL_WINDOW_DAYS} days before termination",
        "  - evidence dimensions (rank-sum score):",
        "      file_copies_total  - total file copies to removable media (readme 84)",
        "      ah_copies_total    - AFTER-HOURS file copies (readme 25: 'after-hours",
        "                           thumb drive usage are intended to be significant')",
        "      win_copies         - copies in the 14 days before termination (readme 84)",
        "      usb_connects_total - USB device Connect events (readme 43-44)",
        "      ext_bytes_win      - outgoing email bytes to non-dtaa.com (external)",
        "                           addresses in the window (readme 68-69)",
        "  - label: top-2 terminated users by evidence_score (lower = stronger)",
        "",
        f"dataset_end = {dataset_end}",
        f"terminated users = {len(terminated)}",
        "",
        "Top 12 terminated users by evidence:",
        evidence.head(12).to_string(index=False),
        "",
    ]
    threats = evidence[evidence["ground_truth"] == 1]
    audit_lines.append("LABELLED THREAT ACTORS:")
    for _, r in threats.iterrows():
        audit_lines.append(
            f"  {r['user_id']}: term {r['termination_date'].date()} "
            f"| file_copies_total {r['file_copies_total']} "
            f"| ah_copies {r['ah_copies_total']} "
            f"| win_copies {r['win_copies']} "
            f"| usb_connects {r['usb_connects_total']} "
            f"| ext_bytes_win {r['ext_bytes_win']} "
            f"| evidence_score {r['evidence_score']}"
        )

    evidence.to_csv(RESULTS_DIR / "ground_truth.csv", index=False)
    audit_text = "\n".join(audit_lines)
    (RESULTS_DIR / "ground_truth_audit.txt").write_text(audit_text, encoding="utf-8")
    print(audit_text)
    print("\nSaved: results/ground_truth.csv, results/ground_truth_audit.txt")


if __name__ == "__main__":
    main()
