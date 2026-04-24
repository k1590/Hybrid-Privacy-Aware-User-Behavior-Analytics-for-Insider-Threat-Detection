import streamlit as st
import pandas as pd
import time
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from simulator import simulate_attack, get_attack_types_list, get_severity_color
from report import generate_report
from auth import login
from user_profiles import load_profiles
import io

# ==================== PAGE CONFIG ====================
st.set_page_config(
    page_title="SOC - Insider Threat Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ==================== DEFAULT THRESHOLDS ====================
DEFAULT_HIGH_THRESHOLD = 0.8
DEFAULT_MED_THRESHOLD = 0.5

# ==================== THEME & STYLES ====================
def apply_theme_css(theme):
    """Apply theme-specific CSS."""
    if theme == "dark":
        st.markdown("""
        <style>
        .stApp { background-color: #0f172a; }
        </style>
        """, unsafe_allow_html=True)
    else:
        st.markdown("""
        <style>
        .stApp { background-color: #f8fafc; }
        </style>
        """, unsafe_allow_html=True)

# ==================== RISK ENGINE ====================
def recalculate_risk(df, threshold_high=0.8, threshold_med=0.5):
    """Calculate risk scores with configurable thresholds."""
    cols = [
        'after_hours_ratio','login_count','unique_pcs',
        'email_count','email_anomaly','total_logins',
        'high_activity','multi_pc_flag','total_attachments'
    ]
    
    for col in cols:
        if col not in df.columns:
            df[col] = 0
    
    df = df.fillna(0)
    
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
    
    high_th = df['risk_score'].quantile(threshold_high)
    med_th = df['risk_score'].quantile(threshold_med)
    
    df['label'] = df['risk_score'].apply(
        lambda x: 2 if x >= high_th else 1 if x >= med_th else 0
    )
    
    anomaly_th = df['total_logins'].quantile(0.85)
    df['anomaly'] = (df['total_logins'] > anomaly_th).astype(int)
    
    df['final_risk'] = df['label'] + df['anomaly']
    df['final_risk'] = df['final_risk'].clip(0, 2)
    
    return df

# ==================== PROFILE COMPARISON ====================
def get_user_vs_normal(user_id, df_row, profile_store, feature_cols):
    """Compare user's behavior to their baseline."""
    if user_id not in profile_store.profiles:
        return {"status": "no_profile", "message": "No baseline established"}
    
    profile = profile_store.profiles[user_id]
    confidence = profile.get_confidence()
    
    if confidence < 0.3:
        return {"status": "insufficient_data", "confidence": confidence}
    
    comparison = {"status": "ok", "confidence": confidence, "features": {}}
    max_deviation = 0.0
    
    for col in feature_cols:
        if col in df_row.index and col in profile.baseline_features:
            current = df_row[col]
            mean = profile.baseline_features[col]['mean']
            std = profile.baseline_features[col]['std']
            
            if std > 0:
                z = (current - mean) / std
                deviation = abs(z)
                max_deviation = max(max_deviation, deviation)
                comparison["features"][col] = {
                    "current": current, "normal": mean,
                    "z_score": round(z, 2),
                    "status": "high" if deviation > 2 else "normal"
                }
    
    comparison["max_deviation"] = round(max_deviation, 2)
    return comparison

# ==================== EXPORT FUNCTIONS ====================
def export_to_csv(df):
    """Export DataFrame to CSV."""
    return df.to_csv(index=False).encode('utf-8')

# ==================== LOAD PROFILES ====================
@st.cache_data
def load_user_profiles_cached():
    try:
        return load_profiles("data")
    except:
        return None

profile_store = load_user_profiles_cached()

# ==================== LOGIN ====================
if 'logged_in' not in st.session_state:
    st.session_state.logged_in = False

if not st.session_state.logged_in:
    login()
    st.stop()

# ==================== SIDEBAR ====================
with st.sidebar:
    st.title("🛡️ SOC Dashboard")
    
    # File Upload
    st.header("📂 Upload Data")
    uploaded_file = st.file_uploader("Choose CSV file", type=["csv"], key="upload")
    if uploaded_file is not None:
        try:
            df_loaded = pd.read_csv(uploaded_file)
            df_loaded = recalculate_risk(df_loaded, DEFAULT_HIGH_THRESHOLD, DEFAULT_MED_THRESHOLD)
            st.session_state.df = df_loaded
            st.success(f"Loaded {len(df_loaded)} rows!")
        except Exception as e:
            st.error(f"Error: {e}")
    
    st.divider()
    
    # Theme
    st.header("🎨 Theme")
    theme = st.toggle("Dark Mode", value=True)
    apply_theme_css("dark" if theme else "light")
    
    st.divider()
    
    # Filters
    st.header("🔍 Filters")
    
    risk_filter = st.multiselect(
        "Risk Level",
        options=[0, 1, 2],
        default=[0, 1, 2],
        key="risk_filter"
    )
    
    search_user = st.text_input("Search User", placeholder="Enter username...", key="search_user")
    
    st.divider()
    
    # Thresholds
    st.header("⚙️ Risk Thresholds")
    high_threshold = st.slider("High Risk", 0.5, 1.0, DEFAULT_HIGH_THRESHOLD, key="high_th")
    med_threshold = st.slider("Medium Risk", 0.1, 0.5, DEFAULT_MED_THRESHOLD, key="med_th")
    
    st.divider()
    
    # Export
    st.header("💾 Export")
    export_format = st.radio("Format", ["CSV", "Excel"], key="export_fmt")
    
    if export_format == "CSV":
        csv_data = export_to_csv(st.session_state.get('df', pd.DataFrame()))
        st.download_button(
            "Download CSV",
            data=csv_data,
            file_name="risk_report.csv",
            mime="text/csv",
            key="download_csv"
        )
    
    st.divider()
    
    # Statistics
    if profile_store:
        st.metric("User Profiles", len(profile_store.profiles))

# ==================== MAIN ====================
st.title("🛡️ Insider Threat Detection System (Hybrid)")

# Load Data
if 'df' not in st.session_state:
    try:
        df_init = pd.read_csv("results/final_output.csv")
        df_init = recalculate_risk(df_init, high_threshold, med_threshold)
        st.session_state.df = df_init
    except:
        st.session_state.df = pd.DataFrame()

df = st.session_state.df

# Apply Filters
if not df.empty:
    if risk_filter and len(risk_filter) < 3:
        df = df[df['final_risk'].isin(risk_filter)]
    if search_user:
        df = df[df['user'].astype(str).str.contains(search_user, case=False, na=False)]

# Alert Banner
if not df.empty and df['final_risk'].max() >= 2:
    st.error("⚠️ HIGH RISK DETECTED - Immediate Attention Required!")

# ==================== METRICS ====================
if not df.empty:
    col1, col2, col3, col4, col5 = st.columns(5)
    
    with col1:
        st.metric("Total Users", len(df))
    with col2:
        st.metric("High Risk", len(df[df.final_risk >= 2]))
    with col3:
        st.metric("Medium Risk", len(df[df.final_risk == 1]))
    with col4:
        st.metric("Low Risk", len(df[df.final_risk == 0]))
    with col5:
        avg_risk = df.risk_score.mean()
        st.metric("Avg Risk Score", f"{avg_risk:.2f}")

# Sort Data
df_sorted = df.sort_values(
    by=['final_risk', 'risk_score', 'total_logins'],
    ascending=False
) if not df.empty else df

# ==================== TABS ====================
tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "📊 Dashboard",
    "👥 Users",
    "📈 Analytics",
    "🔍 Analysis",
    "⚙️ Settings"
])

# ==================== TAB 1: DASHBOARD ====================
with tab1:
    st.subheader("🔴 High Risk Users")
    if not df_sorted.empty:
        high_risk = df_sorted[df_sorted.final_risk >= 2]
        if not high_risk.empty:
            st.dataframe(
                high_risk[['user', 'risk_score', 'final_risk']].head(10),
                use_container_width=True,
                hide_index=True
            )
        else:
            st.success("No high risk users detected")
    
    st.divider()
    
    # Risk Distribution
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("Risk Distribution")
        risk_counts = df.final_risk.value_counts().sort_index()
        fig_pie = px.pie(
            values=risk_counts.values,
            names=["Low", "Medium", "High"],
            title="Users by Risk Level",
            color_discrete_sequence=["#22c55e", "#f59e0b", "#ef4444"]
        )
        st.plotly_chart(fig_pie, use_container_width=True)
    
    with col2:
        st.subheader("Risk Score Distribution")
        fig_hist = px.histogram(
            df,
            x="risk_score",
            nbins=30,
            title="Risk Score Histogram",
            color_discrete_sequence=["#3b82f6"]
        )
        st.plotly_chart(fig_hist, use_container_width=True)
    
    st.divider()
    
    # Timeline
    st.subheader("📅 Activity Timeline")
    if not df.empty:
        df_timeline = df.copy()
        if 'time' not in df_timeline.columns:
            df_timeline['time'] = pd.date_range(start='2024-01-01', periods=len(df_timeline), freq='h')
        
        fig_line = px.line(
            df_timeline,
            x="time",
            y="total_logins",
            title="Login Activity Over Time"
        )
        st.plotly_chart(fig_line, use_container_width=True)

# ==================== TAB 2: USERS ====================
with tab2:
    st.subheader("User Analysis")
    
    # User Select
    user_list = df_sorted['user'].tolist() if not df_sorted.empty else []
    
    if user_list:
        user_id = st.selectbox(
            "Select User",
            user_list,
            key="user_select"
        )
        
        if user_id:
            user_data = df_sorted[df_sorted['user'] == user_id]
            
            col1, col2 = st.columns([1, 2])
            
            with col1:
                st.markdown("### User Details")
                st.dataframe(user_data, use_container_width=True, hide_index=True)
            
            with col2:
                st.markdown("### vs Your Normal")
                comparison_cols = ['after_hours_ratio', 'login_count', 'unique_pcs', 
                                'email_count', 'total_logins', 'total_attachments']
                
                if profile_store:
                    row = user_data.iloc[0] if not user_data.empty else None
                    if row is not None:
                        comparison = get_user_vs_normal(user_id, row, profile_store, comparison_cols)
                        
                        if comparison["status"] == "ok":
                            st.metric("Profile Confidence", 
                                   f"{comparison['confidence']:.0%}")
                            st.metric("Max Deviation", 
                                   f"{comparison['max_deviation']} std")
                            
                            for feat, data in comparison["features"].items():
                                color = "red" if data["status"] == "high" else "green"
                                st.markdown(f":{color}[**{feat}**: {data['current']:.2f} (normal: {data['normal']:.2f}, z={data['z_score']})")
                        elif comparison["status"] == "no_profile":
                            st.info("No baseline established yet")
                        elif comparison["status"] == "insufficient_data":
                            st.warning(f"Building baseline... ({comparison['confidence']:.0%})")
            
            st.markdown("### Feature Breakdown")
            features = ['after_hours_ratio', 'login_count', 'unique_pcs', 
                      'email_count', 'total_logins', 'total_attachments']
            available = [f for f in features if f in df.columns]
            
            if available:
                fig_bar = px.bar(
                    user_data[available].T,
                    title=f"Feature Values for {user_id}"
                )
                st.plotly_chart(fig_bar, use_container_width=True)
    else:
        st.info("No users found. Upload data to analyze.")
    
    st.divider()
    
    # All Users Table
    st.markdown("### All Users Ranked")
    
    # Define all columns to display
    display_cols = [
        'user', 'after_hours', 'total_logins', 'after_hours_ratio', 'login_count',
        'high_activity', 'unique_pcs', 'multi_pc_flag', 'email_count', 'email_anomaly',
        'avg_email_size', 'total_attachments', 'risk_score', 'label', 'ml_prob',
        'global_anomaly', 'profile_anomaly', 'profile_confidence', 'ml_score',
        'adaptive_profile_weight', 'hybrid_risk', 'final_risk', 'baseline_login',
        'drift_score', 'drift_flag', 'alert'
    ]
    
    if not df_sorted.empty:
        # Filter to existing columns only
        available_cols = [c for c in display_cols if c in df_sorted.columns]
        
        # Create styled dataframe
        def style_final_risk(val):
            if val >= 2:
                return 'background-color: #ef4444; color: white'
            elif val == 1:
                return 'background-color: #f59e0b; color: black'
            else:
                return 'background-color: #22c55e; color: white'
        
        styled_df = df_sorted[available_cols].style.map(
            style_final_risk, 
            subset=['final_risk']
        ).format(precision=2, na_rep='-')
        
        st.dataframe(
            styled_df,
            use_container_width=True,
            hide_index=True,
            height=600
        )

# ==================== TAB 3: ANALYTICS ====================
with tab3:
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("Risk Heatmap (Hour × Day)")
        if not df.empty and 'risk_score' in df.columns:
            df_heat = df.copy()
            n = len(df_heat)
            df_heat['hour'] = [i % 24 for i in range(n)]
            df_heat['day'] = [i % 7 for i in range(n)]
            
            heat_data = df_heat.pivot_table(
                values='risk_score',
                index='hour',
                columns='day',
                aggfunc='mean'
            ).fillna(0)
            
            fig_heat = px.imshow(
                heat_data,
                title="Risk Score by Hour and Day",
                color_continuous_scale="RdYlGn_r"
            )
            st.plotly_chart(fig_heat, use_container_width=True)
    
    with col2:
        st.subheader("Feature Correlation")
        if not df.empty:
            numeric_cols = df.select_dtypes(include=['number']).columns
            corr = df[numeric_cols].corr() if len(numeric_cols) > 1 else pd.DataFrame()
            
            if not corr.empty:
                fig_corr = px.imshow(
                    corr,
                    title="Feature Correlation",
                    color_continuous_scale="RdBu"
                )
                st.plotly_chart(fig_corr, use_container_width=True)
    
    st.divider()
    
    st.subheader("Feature Importance")
    if not df.empty:
        feature_cols = ['after_hours_ratio', 'login_count', 'unique_pcs', 
                       'email_count', 'total_logins', 'total_attachments']
        available = [f for f in feature_cols if f in df.columns]
        
        if available:
            importance = df[available].corrwith(df['risk_score']).abs()
            importance = importance.sort_values(ascending=True)
            
            fig_imp = px.bar(
                importance,
                title="Feature Importance (Correlation with Risk)",
                orientation='h'
            )
            st.plotly_chart(fig_imp, use_container_width=True)

# ==================== TAB 4: ANALYSIS ====================
with tab4:
    st.subheader("🔍 Why High Risk?")
    
    high_risk_users = df_sorted[df_sorted.final_risk >= 2]
    
    if not high_risk_users.empty:
        for _, user in high_risk_users.head(5).iterrows():
            with st.expander(f"User: {user['user']} (Risk: {user['final_risk']})"):
                reasons = []
                
                if user.get('after_hours_ratio', 0) > 0.5:
                    reasons.append("High after-hours activity")
                if user.get('multi_pc_flag', 0) == 1:
                    reasons.append("Multiple PC access")
                if user.get('email_anomaly', 0) == 1:
                    reasons.append("Unusual email pattern")
                if user.get('high_activity', 0) == 1:
                    reasons.append("High login activity")
                if 'total_logins' in user.index and 'total_logins' in df.columns:
                    if user.get('total_logins', 0) > df['total_logins'].quantile(0.85):
                        reasons.append("Above 85th percentile logins")
                
                if reasons:
                    for reason in reasons:
                        st.markdown(f"- {reason}")
                else:
                    st.markdown("- Multiple factors combined")
    
    st.divider()
    
    st.subheader("💡 Recommendations")
    st.markdown("""
    - **High Risk**: Immediate investigation required
    - **Medium Risk**: Monitor for 7 days
    - **Low Risk**: Continue monitoring
    """)
    
    st.divider()
    
    st.subheader("🎯 Attack Simulation")
    
    # Import attack functions
    from simulator import get_attack_types_list, get_severity_color, ATTACK_TYPES
    
    # Attack type selector
    attack_types = get_attack_types_list()
    attack_options = {at["name"]: at["type"] for at in attack_types}
    attack_names = list(attack_options.keys())
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        selected_attack = st.selectbox(
            "Select Attack Type",
            options=attack_names,
            key="attack_type_select"
        )
        
        # Show attack description
        if selected_attack:
            attack_key = attack_options[selected_attack]
            attack_info = next(at for at in attack_types if at["type"] == attack_key)
            severity_color = get_severity_color(attack_info["severity"])
            st.markdown(f"""
            <div style='padding: 10px; border-left: 4px solid {severity_color}; background: rgba(0,0,0,0.2); margin: 10px 0;'>
                <strong style='color: {severity_color};'>{attack_info['severity']}</strong>
                <p style='margin: 5px 0 0 0; color: #94a3b8;'>{attack_info['description']}</p>
            </div>
            """, unsafe_allow_html=True)
    
    with col2:
        st.markdown("###")
        # Attack button with styling
        if st.button(
            "Execute Attack",
            type="primary",
            use_container_width=True,
            key="sim_attack"
        ):
            # Get the attack type key
            attack_type_key = attack_options[selected_attack]
            
            # Execute the attack
            df_attack, attack_details = simulate_attack(
                df.copy(), 
                attack_type=attack_type_key
            )
            df_attack = recalculate_risk(df_attack, high_threshold, med_threshold)
            st.session_state.df = df_attack
            
            # Add to attack history (initialize if not exists)
            if 'attack_history' not in st.session_state:
                st.session_state.attack_history = []
            
            st.session_state.attack_history.append(attack_details)
            
            # Show alert
            severity_color = get_severity_color(attack_details['severity'])
            st.markdown(f"""
            <div style='background: {severity_color}20; border: 2px solid {severity_color}; border-radius: 10px; padding: 15px; margin: 10px 0;'>
                <strong style='color: {severity_color}; font-size: 18px;'>ATTACK DETECTED: {attack_details['name']}</strong>
                <p style='margin: 5px 0 0 0;'>User: <strong>{attack_details['user']}</strong></p>
                <p style='margin: 5px 0 0 0;'>Severity: <strong style='color: {severity_color};'>{attack_details['severity']}</strong></p>
            </div>
            """, unsafe_allow_html=True)
            
            st.rerun()
    
    # Attack History Panel
    st.markdown("### Attack History")
    
    # Initialize on first load
    if 'attack_history' not in st.session_state:
        st.session_state.attack_history = []
    
    if st.session_state.attack_history:
        for i, attack in enumerate(reversed(st.session_state.attack_history[-5:])):
            severity_color = get_severity_color(attack['severity'])
            
            with st.expander(f"ATTACK: {attack['name']} - {attack['user']} ({attack['severity']})"):
                st.markdown(f"""
                <p><strong>Type:</strong> {attack['name']}</p>
                <p><strong>User:</strong> {attack['user']}</p>
                <p><strong>Severity:</strong> <span style='color: {severity_color};'>{attack['severity']}</span></p>
                <p><strong>Time:</strong> {attack['timestamp']}</p>
                """, unsafe_allow_html=True)
                
                # Show changes
                if attack.get('changes'):
                    st.markdown("#### Changes:")
                    changes_data = []
                    for k, v in attack['changes'].items():
                        if isinstance(v, dict) and 'before' in v:
                            changes_data.append({
                                "Feature": k,
                                "Before": round(v['before'], 2) if isinstance(v['before'], (int, float)) else v['before'],
                                "After": round(v['after'], 2) if isinstance(v['after'], (int, float)) else v['after']
                            })
                    if changes_data:
                        st.dataframe(pd.DataFrame(changes_data), hide_index=True, use_container_width=True)
    else:
        st.info("No attacks simulated yet. Select an attack type above and click 'Execute Attack'.")
    
    # Clear attack history button
    if st.session_state.attack_history:
        if st.button("Clear Attack History", key="clear_attacks"):
            st.session_state.attack_history = []
            st.rerun()

# ==================== TAB 5: SETTINGS ====================
with tab5:
    st.subheader("⚙️ System Settings")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("#### Risk Weights")
        st.slider("After Hours", 0.5, 3.0, 2.5, key="w1")
        st.slider("Login Count", 0.5, 3.0, 2.0, key="w2")
        st.slider("Unique PCs", 0.5, 3.0, 1.8, key="w3")
        st.slider("Email Count", 0.5, 3.0, 1.5, key="w4")
    
    with col2:
        st.markdown("#### Detection Settings")
        st.slider("Anomaly Threshold", 0.7, 0.99, 0.85, key="d1")
        st.slider("Profile Confidence", 0.0, 1.0, 0.3, key="d2")
        st.slider("Z-Score", 1.0, 3.0, 2.0, key="d3")
    
    st.divider()
    
    st.subheader("📋 About")
    st.markdown("""
    **Insider Threat Detection System (Hybrid)**
    
    - Machine Learning (Random Forest)
    - User Profile-Based Anomaly Detection
    - Privacy-Aware Risk Scoring
    - Real-Time Monitoring
    """)
    
    if st.button("Refresh Data", key="refresh"):
        st.cache_data.clear()
        st.rerun()

# ==================== FOOTER ====================
st.divider()
st.caption("🛡️ SOC Dashboard | Insider Threat Detection | v2.0")

# Auto Refresh
if not df.empty:
    time.sleep(10)
    st.rerun()