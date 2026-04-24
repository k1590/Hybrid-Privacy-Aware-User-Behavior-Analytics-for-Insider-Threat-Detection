import pandas as pd
from sklearn.preprocessing import StandardScaler

print("Loading logon dataset...")

logon = pd.read_csv("data/logon.csv", nrows=5000)

print("\nFirst 5 rows:")
print(logon.head())

print("\nColumns in dataset:")
print(logon.columns)

print("\nDataset shape:")
print(logon.shape)
print("\nLoading email dataset...")

email = pd.read_csv("data/email.csv", nrows=5000)

print(email.head())

print("\nEmail columns:")
print(email.columns)
# convert date column to datetime
logon['date'] = pd.to_datetime(logon['date'])

# extract hour
logon['hour'] = logon['date'].dt.hour

# extract day
logon['day'] = logon['date'].dt.day

# extract month
logon['month'] = logon['date'].dt.month

print("\nLogon dataset with time features:")
print(logon[['user','hour','day','month']].head())
# create after-hours flag
logon['after_hours'] = logon['hour'].apply(lambda x: 1 if (x < 6 or x > 20) else 0)

print("\nAfter-hours detection:")
print(logon[['user','hour','after_hours']].head(10))
# create after-hours flag
logon['after_hours'] = logon['hour'].apply(lambda x: 1 if (x < 6 or x > 20) else 0)

print("\nAfter-hours detection:")
print(logon[['user','hour','after_hours']].head(10))
# aggregate per user
user_behavior = logon.groupby('user').agg({
    'after_hours': 'sum',
    'user': 'count'
}).rename(columns={'user': 'total_logins'})

print("\nUser behavior summary:")
print(user_behavior.head())
# calculate ratio
user_behavior['after_hours_ratio'] = user_behavior['after_hours'] / user_behavior['total_logins']

print("\nUser behavior with ratio:")
print(user_behavior.head())
# login frequency per user
login_counts = logon.groupby('user').size().reset_index(name='login_count')

print("\nLogin counts per user:")
print(login_counts.head())
# threshold (you can adjust later)
threshold = login_counts['login_count'].mean() + 2 * login_counts['login_count'].std()

login_counts['high_activity'] = login_counts['login_count'].apply(
    lambda x: 1 if x > threshold else 0
)

print("\nHigh activity users:")
print(login_counts.head())
# unique PCs used per user
pc_usage = logon.groupby('user')['pc'].nunique().reset_index(name='unique_pcs')

print("\nPC usage per user:")
print(pc_usage.head())
# threshold for unusual PC usage
pc_threshold = 3

pc_usage['multi_pc_flag'] = pc_usage['unique_pcs'].apply(
    lambda x: 1 if x > pc_threshold else 0
)

print("\nMulti-PC detection:")
print(pc_usage.head())
# merge features
final_features = user_behavior.merge(login_counts, on='user')
final_features = final_features.merge(pc_usage, on='user')

print("\nFinal feature dataset:")
print(final_features.head())
# email count per user
email_counts = email.groupby('user').size().reset_index(name='email_count')

print("\nEmail count per user:")
print(email_counts.head())
# average email size
email_size = email.groupby('user')['size'].mean().reset_index(name='avg_email_size')

print("\nAverage email size:")
print(email_size.head())
# total attachments sent
attachments = email.groupby('user')['attachments'].sum().reset_index(name='total_attachments')

print("\nAttachment usage:")
print(attachments.head())
# threshold for email anomaly
email_threshold = email_counts['email_count'].mean() + 2 * email_counts['email_count'].std()

email_counts['email_anomaly'] = email_counts['email_count'].apply(
    lambda x: 1 if x > email_threshold else 0
)

print("\nEmail anomaly detection:")
print(email_counts.head())
# merge email features
final_features = final_features.merge(email_counts, on='user', how='left')
final_features = final_features.merge(email_size, on='user', how='left')
final_features = final_features.merge(attachments, on='user', how='left')

# fill missing values (important!)
final_features = final_features.fillna(0)

print("\nFinal dataset with email features:")
print(final_features.head())
# drop user column first
final_features = final_features.drop(columns=['user'])

# scaling
from sklearn.preprocessing import StandardScaler
scaler = StandardScaler()

features_to_scale = [
    'total_logins',
    'after_hours_ratio',
    'login_count',
    'unique_pcs',
    'email_count',
    'avg_email_size',
    'total_attachments'
]

final_features[features_to_scale] = scaler.fit_transform(final_features[features_to_scale])

# SAVE FILE (AFTER everything)
final_features.to_csv("data/final_features.csv", index=False)

print("Dataset saved successfully!")