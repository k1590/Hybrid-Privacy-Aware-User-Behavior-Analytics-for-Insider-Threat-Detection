import random
import pandas as pd
from datetime import datetime

ATTACK_TYPES = {
    "data_exfiltration": {
        "name": "Data Exfiltration",
        "description": "Unusual high volume of email/d attachments",
        "severity": "High",
        "changes": {
            "email_count": lambda: random.randint(50, 100),
            "total_attachments": lambda: random.randint(10, 50),
            "avg_email_size": lambda: random.uniform(2, 4),
        }
    },
    "privilege_abuse": {
        "name": "Privilege Abuse",
        "description": "Accessing multiple PCs unexpectedly",
        "severity": "High",
        "changes": {
            "unique_pcs": lambda: random.randint(3, 5),
            "multi_pc_flag": 1,
        }
    },
    "after_hours": {
        "name": "After Hours Access",
        "description": "Login activity during off-hours",
        "severity": "Medium",
        "changes": {
            "after_hours_ratio": lambda: random.uniform(2, 4),
            "after_hours": lambda: random.randint(5, 15),
        }
    },
    "brute_force": {
        "name": "Brute Force Attack",
        "description": "Unusual number of login attempts",
        "severity": "Critical",
        "changes": {
            "login_count": lambda: random.randint(30, 50),
            "total_logins": lambda: random.randint(100, 200),
            "high_activity": 1,
        }
    },
    "malware": {
        "name": "Malware Execution",
        "description": "Suspicious process behavior",
        "severity": "High",
        "changes": {
            "high_activity": 1,
            "email_anomaly": 1,
            "after_hours_ratio": lambda: random.uniform(1, 2),
        }
    },
    "credential_theft": {
        "name": "Credential Theft",
        "description": "Multiple indicators combined",
        "severity": "Critical",
        "changes": {
            "login_count": lambda: random.randint(20, 40),
            "unique_pcs": lambda: random.randint(2, 4),
            "multi_pc_flag": 1,
            "email_count": lambda: random.randint(20, 50),
            "high_activity": 1,
        }
    }
}

SEVERITY_COLORS = {
    "Low": "#22c55e",
    "Medium": "#f59e0b",
    "High": "#f97316",
    "Critical": "#ef4444"
}

def simulate_attack(df, attack_type=None, target_user=None):
    """
    Simulate an insider threat attack.
    
    Args:
        df: DataFrame with user data
        attack_type: Type of attack (if None, randomly selected)
        target_user: Specific user ID to attack (if None, randomly selected)
    
    Returns:
        Modified DataFrame, attack details dict
    """
    if df.empty:
        return df, {
            "type": "error",
            "message": "No data available",
            "timestamp": datetime.now().isoformat(),
            "user": None,
            "changes": {}
        }
    
    # Select random attack type if not specified
    if attack_type is None:
        attack_type = random.choice(list(ATTACK_TYPES.keys()))
    
    attack_info = ATTACK_TYPES.get(attack_type, ATTACK_TYPES["data_exfiltration"])
    
    # Select random user if not specified
    if target_user is None:
        idx = random.randint(0, len(df) - 1)
    else:
        # Find user by ID
        if 'user' in df.columns:
            matching = df[df['user'].astype(str) == str(target_user)]
            if not matching.empty:
                idx = matching.index[0]
            else:
                idx = random.randint(0, len(df) - 1)
        else:
            idx = random.randint(0, len(df) - 1)
    
    user = df.iloc[idx]['user'] if 'user' in df.columns else f"USER_{idx}"
    
    # Store original values for comparison
    original_values = {}
    if 'user' in df.columns:
        original_values['user'] = df.iloc[idx]['user']
    
    feature_cols = ['after_hours', 'total_logins', 'after_hours_ratio', 'login_count',
                'high_activity', 'unique_pcs', 'multi_pc_flag', 'email_count', 
                'email_anomaly', 'avg_email_size', 'total_attachments']
    
    for col in feature_cols:
        if col in df.columns:
            original_values[col] = df.iloc[idx][col]
    
    # Apply attack changes
    changes = {}
    for col, change_func in attack_info["changes"].items():
        if col in df.columns:
            if callable(change_func):
                new_value = change_func()
            else:
                new_value = change_func
            
            old_value = df.iloc[idx][col]
            df.loc[df.index[idx], col] = new_value
            changes[col] = {"before": old_value, "after": new_value}
    
    # Calculate risk score change
    if 'risk_score' in df.columns:
        old_risk = df.iloc[idx]['risk_score']
        # Recalculate risk score
        df = recalculate_after_attack(df, idx)
        new_risk = df.iloc[idx]['risk_score']
        changes['risk_score'] = {"before": old_risk, "after": new_risk}
    
    attack_details = {
        "type": attack_type,
        "name": attack_info["name"],
        "description": attack_info["description"],
        "severity": attack_info["severity"],
        "timestamp": datetime.now().isoformat(),
        "user": user,
        "changes": changes,
        "message": f"Attack detected: {attack_info['name']} by user {user}"
    }
    
    return df, attack_details


def recalculate_after_attack(df, idx):
    """Recalculate risk score after attack modifications."""
    cols = ['after_hours_ratio', 'login_count', 'unique_pcs', 'email_count', 
            'email_anomaly', 'total_logins', 'high_activity', 'multi_pc_flag', 
            'total_attachments']
    
    for col in cols:
        if col not in df.columns:
            df[col] = 0
    
    df_norm = df.copy()
    for col in cols:
        if df[col].std() != 0:
            df_norm[col] = (df[col] - df[col].mean()) / df[col].std()
        else:
            df_norm[col] = 0
    
    df['risk_score'] = (
        df_norm['after_hours_ratio'] * 2.5 +
        df_norm['login_count'] * 2 +
        df_norm['total_logins'] * 2 +
        df_norm['unique_pcs'] * 1.8 +
        df_norm['email_count'] * 1.5 +
        df_norm['total_attachments'] * 1.2 +
        df['email_anomaly'] * 2 +
        df['multi_pc_flag'] * 2 +
        df['high_activity'] * 1.5
    )
    
    return df


def get_attack_types_list():
    """Return list of available attack types."""
    return [
        {
            "type": key,
            "name": info["name"],
            "description": info["description"],
            "severity": info["severity"]
        }
        for key, info in ATTACK_TYPES.items()
    ]


def get_severity_color(severity):
    """Return color for severity level."""
    return SEVERITY_COLORS.get(severity, "#64748b")