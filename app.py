import streamlit as st
import pandas as pd
import time
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from simulator import simulate_attack, get_attack_types_list, get_severity_color, recompute_risk
from risk_engine import ENGINE_FEATURES
from report import generate_report
from auth import login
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

# ==================== DARK TABLE RENDERER ====================
# st.dataframe renders inside an iframe/shadow DOM — external CSS cannot reach it.
# The fix: render tables as raw HTML via st.markdown, which IS in the main DOM.

SOC_TABLE_CSS = """
<style>
.soc-table-wrapper {
    width: 100%;
    overflow-x: auto;
    overflow-y: auto;
    border-radius: 8px;
    border: 1px solid #1e3a5f;
    box-shadow: 0 4px 24px rgba(0,0,0,0.6), inset 0 1px 0 rgba(59,130,246,0.1);
    margin-bottom: 1rem;
    background-color: #0d1b2e;
}
.soc-table-wrapper::-webkit-scrollbar { width: 6px; height: 6px; }
.soc-table-wrapper::-webkit-scrollbar-track { background: #071524; }
.soc-table-wrapper::-webkit-scrollbar-thumb { background: #1e40af; border-radius: 3px; }
.soc-table-wrapper::-webkit-scrollbar-thumb:hover { background: #3b82f6; }

.soc-table.soc-table {
    width: 100%;
    border-collapse: separate;
    border-spacing: 0;
    font-family: 'JetBrains Mono', 'Fira Code', 'Consolas', monospace;
    font-size: 12px;
    background-color: #0d1b2e;
}
.soc-table thead {
    position: sticky;
    top: 0;
    z-index: 2;
}
.soc-table thead tr th {
    background-color: #071524;
    color: #60a5fa;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    padding: 10px 14px;
    border-bottom: 2px solid #1e40af;
    border-right: 1px solid #1e3a5f;
    white-space: nowrap;
    text-align: left;
}
.soc-table thead tr th:last-child { border-right: none; }

.soc-table tbody tr:nth-child(even) td { background-color: #0a1628; }
.soc-table tbody tr:nth-child(odd) td  { background-color: #0d1b2e; }
.soc-table tbody tr:hover td {
    background-color: #112240 !important;
    color: #f1f5f9 !important;
}
.soc-table tbody tr td {
    color: #94a3b8;
    padding: 7px 14px;
    border-bottom: 1px solid #0f2744;
    border-right: 1px solid #0f2744;
    white-space: nowrap;
}
.soc-table tbody tr td:last-child { border-right: none; }

.risk-high { background-color: #450a0a !important; color: #f87171 !important; font-weight: 700; text-align: center; }
.risk-med  { background-color: #431407 !important; color: #fb923c !important; font-weight: 700; text-align: center; }
.risk-low  { background-color: #052e16 !important; color: #4ade80 !important; font-weight: 700; text-align: center; }
</style>
"""

_css_injected = False

def _inject_css_once():
    global _css_injected
    if not _css_injected:
        st.markdown(SOC_TABLE_CSS, unsafe_allow_html=True)
        _css_injected = True


def _cell_class(col, val):
    if col == 'final_risk':
        try:
            v = float(val)
            if v >= 2:   return 'risk-high'
            elif v >= 1: return 'risk-med'
            else:        return 'risk-low'
        except:
            pass
    return ''


def render_soc_table(df: pd.DataFrame, max_rows: int = 500, height: int = 620):
    """Render a DataFrame as a styled dark HTML table (bypasses iframe isolation)."""
    _inject_css_once()
    if df.empty:
        st.info("No data to display.")
        return

    df_show = df.head(max_rows)
    cols = list(df_show.columns)

    header = "<thead><tr>" + "".join(f"<th>{c}</th>" for c in cols) + "</tr></thead>"

    rows_html = []
    for _, row in df_show.iterrows():
        cells = []
        for col in cols:
            val = row[col]
            extra = _cell_class(col, val)
            display = f"{val:.2f}" if isinstance(val, float) else ("-" if pd.isna(val) else str(val))
            cells.append(f'<td class="{extra}">{display}</td>')
        rows_html.append(f"<tr>{''.join(cells)}</tr>")

    body = "<tbody>" + "".join(rows_html) + "</tbody>"
    html = f"""
    <div class="soc-table-wrapper" style="max-height:{height}px;">
        <table class="soc-table">{header}{body}</table>
    </div>
    """
    st.markdown(html, unsafe_allow_html=True)


# ==================== THEME & STYLES ====================
def apply_theme_css(theme):
    if theme == "dark":
        st.markdown("""
        <style>
        .stApp { background-color: #0a1628; }
        section[data-testid="stSidebar"] {
            background-color: #071524;
            border-right: 1px solid #1e3a5f;
        }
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
    """Single risk path through the shared engine.

    - If the frame already carries engine columns (hybrid_risk, ml_prob),
      it is used AS IS (one consistent hybrid definition everywhere).
    - If all 19 engine features are present, full inference runs through the
      saved production scaler + models via simulator.recompute_risk.
    - Otherwise (arbitrary uploads) a PROVISIONAL population-normalized
      score is computed and clearly flagged with 'provisional=1' -- it is
      NOT the production hybrid risk.
    """
    df = df.copy()
    if "hybrid_risk" in df.columns and "ml_prob" in df.columns:
        df["provisional"] = 0
        return df
    missing = [f for f in ENGINE_FEATURES if f not in df.columns]
    if not missing:
        df = recompute_risk(df)
        df["provisional"] = 0
        return df

    cols = [
        'after_hours_ratio', 'login_count', 'unique_pcs',
        'email_count', 'email_anomaly', 'total_logins',
        'high_activity', 'multi_pc_flag', 'total_attachments'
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
    med_th  = df['risk_score'].quantile(threshold_med)
    df['label'] = df['risk_score'].apply(
        lambda x: 2 if x >= high_th else 1 if x >= med_th else 0
    )
    anomaly_th   = df['total_logins'].quantile(0.85)
    df['anomaly'] = (df['total_logins'] > anomaly_th).astype(int)
    df['final_risk'] = (df['label'] + df['anomaly']).clip(0, 2)
    df['hybrid_risk'] = df['risk_score']
    df['provisional'] = 1
    st.warning(
        f"Uploaded CSV is missing {len(missing)} engine features "
        f"({missing[:4]}...). Scores are PROVISIONAL population-normalized "
        f"estimates, not the production hybrid risk.")
    return df


# ==================== BASELINE ENGINE ====================
# Since each user appears once in the CSV, "vs your normal" means
# "vs the population of all OTHER users" — this is always meaningful.

BASELINE_FEATURES = [
    'after_hours_ratio', 'login_count', 'unique_pcs',
    'email_count', 'total_logins', 'total_attachments',
    'after_hours', 'high_activity', 'multi_pc_flag', 'email_anomaly'
]

def build_baselines(df: pd.DataFrame) -> dict:
    """
    For each user: compute population stats using ALL OTHER users (leave-one-out).
    This ensures current != baseline and z-scores are always meaningful.
    Returns: { '__population__': {...}, user_str: { col: {pop_mean, pop_std} } }
    """
    available = [c for c in BASELINE_FEATURES if c in df.columns]
    if 'user' not in df.columns:
        return {}

    result = {}

    # Global population (used for the expander reference)
    global_pop = {}
    for col in available:
        vals = df[col].dropna()
        global_pop[col] = {
            'mean': float(vals.mean()),
            'std':  float(max(vals.std(), 1e-6)),
            'min':  float(vals.min()),
            'max':  float(vals.max()),
            'p25':  float(vals.quantile(0.25)),
            'p75':  float(vals.quantile(0.75)),
        }
    result['__population__'] = global_pop

    # Per-user: leave-one-out population stats
    for user_id, group in df.groupby('user'):
        others = df[df['user'] != user_id]
        user_stats = {}
        for col in available:
            other_vals = others[col].dropna()
            if len(other_vals) < 2:
                # fallback to global if dataset is tiny
                user_stats[col] = {
                    'pop_mean': global_pop[col]['mean'],
                    'pop_std':  global_pop[col]['std'],
                    'p25':      global_pop[col]['p25'],
                    'p75':      global_pop[col]['p75'],
                }
            else:
                user_stats[col] = {
                    'pop_mean': float(other_vals.mean()),
                    'pop_std':  float(max(other_vals.std(), 1e-6)),
                    'p25':      float(other_vals.quantile(0.25)),
                    'p75':      float(other_vals.quantile(0.75)),
                }
        result[str(user_id)] = user_stats

    return result


def get_user_vs_normal(user_id, df_row, baselines: dict, feature_cols: list) -> dict:
    """
    Compare this user's values against the rest-of-population baseline.
    Z-score tells you how many std deviations above/below the average peer this user is.
    """
    available    = [c for c in feature_cols if c in df_row.index]
    uid          = str(user_id)
    pop_baseline = baselines.get(uid) or baselines.get('__population__', {})
    global_pop   = baselines.get('__population__', {})

    if not pop_baseline:
        return {"status": "no_data", "features": {}}

    comparison    = {"status": "ok", "features": {}}
    max_deviation = 0.0

    for col in available:
        if col not in pop_baseline:
            continue
        try:
            current = float(df_row[col]) if pd.notna(df_row[col]) else 0.0
        except (TypeError, ValueError):
            continue

        pop_mean = pop_baseline[col]['pop_mean']
        pop_std  = pop_baseline[col]['pop_std']
        p25      = pop_baseline[col].get('p25', pop_mean - pop_std)
        p75      = pop_baseline[col].get('p75', pop_mean + pop_std)
        z        = round((current - pop_mean) / pop_std, 2)
        deviation = abs(z)
        max_deviation = max(max_deviation, deviation)

        # Percentile rank (approx): what % of users are below this value
        g_vals_approx = global_pop.get(col, {})

        comparison["features"][col] = {
            "current":  round(current, 2),
            "pop_mean": round(pop_mean, 2),
            "pop_std":  round(pop_std, 2),
            "p25":      round(p25, 2),
            "p75":      round(p75, 2),
            "z_score":  z,
            "status":   "critical" if deviation > 3 else "high" if deviation > 2 else "elevated" if deviation > 1 else "normal"
        }

    comparison["max_deviation"] = round(max_deviation, 2)
    return comparison


# ==================== EXPORT ====================
def export_to_csv(df):
    return df.to_csv(index=False).encode('utf-8')


# ==================== REAL DATA LOADERS (cached) ====================
@st.cache_data(show_spinner=False)
def load_daily_activity_cached():
    """user x day activity table produced by explore_data.py (real data)."""
    try:
        return pd.read_csv("results/user_daily_activity.csv",
                           parse_dates=["date"])
    except Exception:
        return pd.DataFrame()


@st.cache_data(show_spinner=False)
def load_hourly_logons_cached():
    """Real login counts per (hour, day-of-week) from logon.csv."""
    try:
        logon = pd.read_csv("data/logon.csv",
                            usecols=["date"],
                            parse_dates=["date"])
        logon["hour"] = logon["date"].dt.hour
        logon["dow"] = logon["date"].dt.dayofweek
        agg = logon.groupby(["hour", "dow"]).size().rename("logons").reset_index()
        return agg
    except Exception:
        return pd.DataFrame()


@st.cache_data(show_spinner=False)
def load_shap_importances_cached():
    try:
        return pd.read_csv("results/shap_importances.csv")
    except Exception:
        return pd.DataFrame()

# ==================== LOGIN ====================
if 'logged_in' not in st.session_state:
    st.session_state.logged_in = False
if not st.session_state.logged_in:
    _login_placeholder = st.empty()
    with _login_placeholder.container():
        login()
    st.stop()

# ==================== SIDEBAR ====================
with st.sidebar:
    st.title("🛡️ SOC Dashboard")

    st.header("📂 Upload Data")
    uploaded_file = st.file_uploader("Choose CSV file", type=["csv"], key="upload")
    if uploaded_file is not None:
        try:
            df_loaded = pd.read_csv(uploaded_file)
            df_loaded = recalculate_risk(df_loaded, DEFAULT_HIGH_THRESHOLD, DEFAULT_MED_THRESHOLD)
            st.session_state.df = df_loaded
            # Force baseline rebuild
            st.session_state.pop('_baseline_hash', None)
            st.success(f"Loaded {len(df_loaded)} rows!")
        except Exception as e:
            st.error(f"Error: {e}")

    st.divider()

    st.header("🎨 Theme")
    theme = st.toggle("Dark Mode", value=True)
    apply_theme_css("dark" if theme else "light")

    st.divider()

    st.header("🔍 Filters")
    risk_filter = st.multiselect(
        "Risk Level", options=[0, 1, 2], default=[0, 1, 2], key="risk_filter"
    )
    search_user = st.text_input("Search User", placeholder="Enter username...", key="search_user")

    st.divider()

    st.header("⚙️ Risk Thresholds")
    high_threshold = st.slider("High Risk",   0.5, 1.0, DEFAULT_HIGH_THRESHOLD, key="high_th")
    med_threshold  = st.slider("Medium Risk", 0.1, 0.5, DEFAULT_MED_THRESHOLD,  key="med_th")

    st.divider()

    st.header("💾 Export")
    export_format = st.radio("Format", ["CSV", "Excel"], key="export_fmt")
    if export_format == "CSV":
        csv_data = export_to_csv(st.session_state.get('df', pd.DataFrame()))
        st.download_button(
            "Download CSV", data=csv_data,
            file_name="risk_report.csv", mime="text/csv", key="download_csv"
        )

    st.divider()


# ==================== MAIN ====================
st.title("🛡️ Insider Threat Detection System (Hybrid)")

if 'df' not in st.session_state:
    try:
        df_init = pd.read_csv("results/final_output.csv")
        df_init = recalculate_risk(df_init, high_threshold, med_threshold)
        st.session_state.df = df_init
    except:
        st.session_state.df = pd.DataFrame()

# Build / refresh baselines whenever data changes
if not st.session_state.df.empty:
    # Use a lightweight hash to detect data changes (avoid huge JSON serialisation)
    _df_hash = str(len(st.session_state.df)) + str(list(st.session_state.df.columns))
    if st.session_state.get('_baseline_hash') != _df_hash:
        st.session_state['baselines']    = build_baselines(st.session_state.df)
        st.session_state['_baseline_hash'] = _df_hash

baselines = st.session_state.get('baselines', {})

df_full = st.session_state.df.copy()   # unfiltered — used for pie chart & analytics
df      = st.session_state.df.copy()   # filtered — used for tables & user lists

if not df.empty:
    if risk_filter is not None and len(risk_filter) < 3:
        df = df[df['final_risk'].isin(risk_filter)]
    if search_user and search_user.strip():
        df = df[df['user'].astype(str).str.contains(search_user.strip(), case=False, na=False)]

if not df_full.empty and df_full['final_risk'].max() >= 2:
    st.error("⚠️ HIGH RISK DETECTED - Immediate Attention Required!")

if not df.empty:
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Filtered Users",  len(df))
    c2.metric("High Risk",       len(df[df.final_risk >= 2]))
    c3.metric("Medium Risk",     len(df[df.final_risk == 1]))
    c4.metric("Low Risk",        len(df[df.final_risk == 0]))
    c5.metric("Avg Risk Score",  f"{df.risk_score.mean():.2f}")
elif not df_full.empty:
    st.warning("No users match the current filters.")

df_sorted = df.sort_values(
    by=['final_risk', 'risk_score', 'total_logins'], ascending=False
) if not df.empty else df

# ==================== TABS ====================
tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "📊 Dashboard", "👥 Users", "📈 Analytics", "🔍 Analysis", "⚙️ Settings"
])

_pd = dict(
    paper_bgcolor='rgba(0,0,0,0)',
    plot_bgcolor='rgba(13,27,46,0.85)',
    font_color='#e2e8f0',
    xaxis=dict(gridcolor='#1e3a5f', zerolinecolor='#1e3a5f'),
    yaxis=dict(gridcolor='#1e3a5f', zerolinecolor='#1e3a5f'),
)

# ── TAB 1: DASHBOARD ──
with tab1:
    st.subheader("🔴 High Risk Users")
    if not df_sorted.empty:
        high_risk = df_sorted[df_sorted.final_risk >= 2]
        if not high_risk.empty:
            render_soc_table(high_risk[['user', 'risk_score', 'final_risk']].head(10), height=280)
        else:
            st.success("No high risk users detected")

    st.divider()
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Risk Distribution")
        # Always use the FULL unfiltered dataset for the distribution chart
        # so filtering doesn't cause a names/values length mismatch
        _label_map   = {0: "Low", 1: "Medium", 2: "High"}
        _color_map   = {0: "#22c55e", 1: "#f59e0b", 2: "#ef4444"}
        _risk_counts = df_full['final_risk'].value_counts().sort_index()
        _pie_labels  = [_label_map[i] for i in _risk_counts.index]
        _pie_colors  = [_color_map[i] for i in _risk_counts.index]
        fig_pie = px.pie(
            values=_risk_counts.values,
            names=_pie_labels,
            title="Users by Risk Level (All Data)",
            color_discrete_sequence=_pie_colors
        )
        fig_pie.update_layout(paper_bgcolor='rgba(0,0,0,0)', font_color='#e2e8f0')
        st.plotly_chart(fig_pie, use_container_width=True)

    with col2:
        st.subheader("Risk Score Distribution")
        fig_hist = px.histogram(df_full, x="risk_score", nbins=30,
                                title="Risk Score Histogram (All Data)",
                                color_discrete_sequence=["#3b82f6"])
        fig_hist.update_layout(**_pd)
        st.plotly_chart(fig_hist, use_container_width=True)

    st.divider()
    st.subheader("📅 Activity Timeline")
    _daily = load_daily_activity_cached()
    if not _daily.empty:
        _daily_tl = _daily.groupby("date")["logons"].sum().reset_index()
        fig_line = px.line(_daily_tl, x="date", y="logons",
                           title="Login Activity Over Time (Real Data, "
                                 "all users)")
        fig_line.update_layout(**_pd)
        st.plotly_chart(fig_line, use_container_width=True)
    elif not df_full.empty:
        df_timeline = df_full.copy()
        if 'time' not in df_timeline.columns:
            df_timeline['time'] = pd.date_range(start='2024-01-01',
                                                periods=len(df_timeline),
                                                freq='h')
        fig_line = px.line(df_timeline, x="time", y="total_logins",
                           title="Login Activity Over Time (SYNTHETIC "
                                 "timeline - no daily activity data)")
        fig_line.update_layout(**_pd)
        st.plotly_chart(fig_line, use_container_width=True)


# ── TAB 2: USERS ──
with tab2:
    st.subheader("User Analysis")
    user_list = df_sorted['user'].tolist() if not df_sorted.empty else []

    if user_list:
        user_id   = st.selectbox("Select User", user_list, key="user_select")
        user_data = df_sorted[df_sorted['user'] == user_id]

        col1, col2 = st.columns([1, 2])
        with col1:
            st.markdown("### User Details")
            detail_df = user_data.T.reset_index()
            detail_df.columns = ['Field', 'Value']
            render_soc_table(detail_df, height=400)

        with col2:
            st.markdown("### vs Your Normal")
            comparison_cols = [c for c in BASELINE_FEATURES if c in df_full.columns]
            row = user_data.iloc[0] if not user_data.empty else None

            if row is not None and baselines:
                comparison = get_user_vs_normal(user_id, row, baselines, comparison_cols)

                if comparison["status"] == "no_data" or not comparison.get("features"):
                    st.warning("Not enough data to compute baseline.")
                else:
                    max_dev = comparison.get("max_deviation", 0)

                    if max_dev > 3:
                        badge_color, badge_label = "#ef4444", "🔴 CRITICAL — Extreme outlier"
                    elif max_dev > 2:
                        badge_color, badge_label = "#f59e0b", "🟠 HIGH — Significantly above peers"
                    elif max_dev > 1:
                        badge_color, badge_label = "#eab308", "🟡 ELEVATED — Somewhat above peers"
                    else:
                        badge_color, badge_label = "#22c55e", "🟢 NORMAL — Within expected range"

                    st.markdown(
                        f"<div style='padding:10px 16px;border-left:4px solid {badge_color};"
                        f"background:rgba(0,0,0,0.25);border-radius:6px;margin-bottom:14px;'>"
                        f"<strong style='color:{badge_color};font-size:14px;'>{badge_label}</strong>"
                        f"<span style='color:#64748b;font-size:11px;margin-left:12px;'>vs all other users · max {max_dev:.2f}σ</span>"
                        f"</div>",
                        unsafe_allow_html=True
                    )

                    rows_html = []
                    for feat, data in comparison["features"].items():
                        status  = data["status"]
                        z       = data["z_score"]
                        current = data["current"]
                        avg     = data["pop_mean"]
                        std     = data["pop_std"]
                        p25     = data["p25"]
                        p75     = data["p75"]

                        # Difference from average as a percentage
                        pct_diff = ((current - avg) / avg * 100) if avg != 0 else 0

                        if status == "critical":
                            row_bg = "#450a0a"; txt = "#fca5a5"; icon = "🔴"
                        elif status == "high":
                            row_bg = "#431407"; txt = "#fcd34d"; icon = "🟠"
                        elif status == "elevated":
                            row_bg = "#422006"; txt = "#fdba74"; icon = "🟡"
                        else:
                            row_bg = "#0d1b2e"; txt = "#6b7280"; icon = "🟢"

                        arrow     = "▲" if current > avg else ("▼" if current < avg else "─")
                        arr_color = "#ef4444" if current > avg else ("#60a5fa" if current < avg else "#475569")
                        pct_color = "#ef4444" if pct_diff > 0 else "#60a5fa"
                        pct_sign  = "+" if pct_diff > 0 else ""

                        # Mini spark bar: position of current value relative to p25–p75 range
                        bar_pct = int(min(abs(z) / 4 * 100, 100))
                        bar_color = "#ef4444" if abs(z) > 2 else "#f59e0b" if abs(z) > 1 else "#3b82f6"

                        rows_html.append(
                            f"<tr style='background:{row_bg};'>"
                            f"<td style='padding:8px 12px;color:#e2e8f0;font-weight:600;white-space:nowrap;'>{icon} {feat}</td>"
                            f"<td style='padding:8px 12px;color:{txt};font-weight:700;text-align:right;'>{current:.2f}</td>"
                            f"<td style='padding:8px 12px;color:#64748b;text-align:right;'>{avg:.2f}<br>"
                            f"<span style='color:#334155;font-size:10px;'>±{std:.2f} · IQR [{p25:.1f}–{p75:.1f}]</span></td>"
                            f"<td style='padding:8px 12px;color:{arr_color};text-align:center;font-size:15px;font-weight:700;'>{arrow}</td>"
                            f"<td style='padding:8px 12px;color:{pct_color};text-align:right;font-size:11px;font-weight:600;'>{pct_sign}{pct_diff:.0f}%</td>"
                            f"<td style='padding:8px 12px;color:{txt};text-align:right;font-weight:700;'>{z:+.2f}σ</td>"
                            f"<td style='padding:8px 12px;min-width:80px;'>"
                            f"<div style='background:#1e3a5f;border-radius:4px;height:7px;width:100%;'>"
                            f"<div style='background:{bar_color};border-radius:4px;height:7px;width:{bar_pct}%;'></div>"
                            f"</div></td>"
                            f"</tr>"
                        )

                    st.markdown(
                        '<div class="soc-table-wrapper" style="max-height:440px;">'
                        '<table class="soc-table" style="width:100%;">'
                        '<thead><tr>'
                        '<th>Feature</th>'
                        '<th style="text-align:right;">This User</th>'
                        '<th style="text-align:right;">Peers Avg<br><span style="font-weight:400;color:#475569;">±std · IQR</span></th>'
                        '<th style="text-align:center;">↕</th>'
                        '<th style="text-align:right;">% Diff</th>'
                        '<th style="text-align:right;">Z-Score</th>'
                        '<th>Severity</th>'
                        '</tr></thead>'
                        '<tbody>' + ''.join(rows_html) + '</tbody>'
                        '</table></div>',
                        unsafe_allow_html=True
                    )
            elif not baselines:
                st.warning("Baseline not built yet — upload or reload your CSV data.")

        st.markdown("### vs Your Historical Baseline (30d vs 7d)")
        _daily_u = load_daily_activity_cached()
        if not _daily_u.empty:
            _du = _daily_u[_daily_u["user"].astype(str) == str(user_id)].copy()
            if not _du.empty:
                _du = _du.sort_values("date")
                _end = _du["date"].max()
                _hist = _du[_du["date"] <= _end - pd.Timedelta(days=7)]
                _hist = _hist[_hist["date"] > _end - pd.Timedelta(days=37)]
                _recent = _du[_du["date"] > _end - pd.Timedelta(days=7)]
                _feats = ["logons", "after_hours_logons", "unique_pcs",
                          "usb_connects", "file_copies", "emails",
                          "email_bytes"]
                _t_rows = []
                if len(_hist) >= 5 and not _recent.empty:
                    for _f in _feats:
                        if _f not in _hist.columns:
                            continue
                        _m = _hist[_f].astype(float).mean()
                        _s = max(_hist[_f].astype(float).std(), 0.001)
                        _r = _recent[_f].astype(float).mean()
                        _z = (_r - _m) / _s
                        _cls = ("critical" if abs(_z) > 3 else
                                "high" if abs(_z) > 2 else
                                "elevated" if abs(_z) > 1 else "normal")
                        _t_rows.append({
                            "daily_feature": _f,
                            "recent_7d_mean": round(_r, 2),
                            "hist_30d_mean": round(_m, 2),
                            "z_score": round(_z, 2),
                            "status": _cls,
                        })
                    if _t_rows:
                        _tdf = pd.DataFrame(_t_rows)
                        _max_tz = _tdf["z_score"].abs().max()
                        st.markdown(
                            f"<div style='padding:8px 14px;border-left:4px "
                            f"solid #3b82f6;background:rgba(0,0,0,0.25);"
                            f"border-radius:6px;margin-bottom:10px;'>"
                            f"<span style='color:#93c5fd;font-size:12px;'>"
                            f"recent 7 days vs own 30-day baseline · "
                            f"max |z| = {_max_tz:.2f}σ · from "
                            f"user_daily_activity.csv (real data)</span>"
                            f"</div>",
                            unsafe_allow_html=True)
                        render_soc_table(_tdf, height=300)
                    else:
                        st.info("Not enough historical days for this user.")
                else:
                    st.info("Not enough historical days for this user.")
            else:
                st.info("No daily activity for this user.")
        else:
            st.caption("(temporal view requires results/"
                       "user_daily_activity.csv)")

        st.markdown("### Feature Breakdown")
        features  = ['after_hours_ratio', 'login_count', 'unique_pcs',
                     'email_count', 'total_logins', 'total_attachments']
        available = [f for f in features if f in df.columns]
        if available:
            fig_bar = px.bar(user_data[available].T, title=f"Feature Values for {user_id}",
                             color_discrete_sequence=["#3b82f6"])
            fig_bar.update_layout(**_pd)
            st.plotly_chart(fig_bar, use_container_width=True)
    else:
        st.info("No users found. Upload data to analyze.")

    st.divider()
    st.markdown("### All Users Ranked")

    display_cols = [
        'user', 'after_hours', 'total_logins', 'after_hours_ratio', 'login_count',
        'high_activity', 'unique_pcs', 'multi_pc_flag', 'email_count', 'email_anomaly',
        'avg_email_size', 'total_attachments', 'file_copies_total',
        'usb_connects_total', 'ext_email_bytes', 'risk_score', 'label', 'ml_prob',
        'global_anomaly_score', 'profile_anomaly', 'profile_confidence',
        'hybrid_risk', 'final_risk', 'drift_score', 'drift_flag', 'alert'
    ]
    _table_placeholder = st.empty()
    with _table_placeholder.container():
        if not df_sorted.empty:
            available_cols = [c for c in display_cols if c in df_sorted.columns]
            render_soc_table(df_sorted[available_cols], height=620)
        else:
            st.info("No users match the current filters.")


# ── TAB 3: ANALYTICS ──
with tab3:
    # Analytics always uses full unfiltered data for meaningful statistical views
    _adf = df_full
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Login Heatmap (Hour × Day of Week)")
        _hourly = load_hourly_logons_cached()
        if not _hourly.empty:
            heat_data = _hourly.pivot_table(
                values="logons", index="hour", columns="dow", aggfunc="sum"
            ).fillna(0)
            heat_data.columns = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
            fig_heat = px.imshow(heat_data,
                                 title="Login Activity by Hour and Day "
                                       "(Real Data)",
                                 color_continuous_scale="RdYlGn_r")
            fig_heat.update_layout(paper_bgcolor='rgba(0,0,0,0)',
                                   font_color='#e2e8f0')
            st.plotly_chart(fig_heat, use_container_width=True)
        elif not _adf.empty and 'risk_score' in _adf.columns:
            df_heat = _adf.copy()
            n = len(df_heat)
            df_heat['hour'] = [i % 24 for i in range(n)]
            df_heat['day']  = [i % 7  for i in range(n)]
            heat_data = df_heat.pivot_table(
                values='risk_score', index='hour', columns='day', aggfunc='mean'
            ).fillna(0)
            fig_heat = px.imshow(heat_data,
                                 title="Risk Score by Hour and Day "
                                       "(SYNTHETIC - no hourly data)",
                                 color_continuous_scale="RdYlGn_r")
            fig_heat.update_layout(paper_bgcolor='rgba(0,0,0,0)',
                                   font_color='#e2e8f0')
            st.plotly_chart(fig_heat, use_container_width=True)

    with col2:
        st.subheader("Feature-Risk Correlation")
        if not _adf.empty:
            numeric_cols = _adf.select_dtypes(include=['number']).columns
            corr = _adf[numeric_cols].corr() if len(numeric_cols) > 1 else pd.DataFrame()
            if not corr.empty:
                fig_corr = px.imshow(corr, title="Feature-Risk Correlation",
                                     color_continuous_scale="RdBu")
                fig_corr.update_layout(paper_bgcolor='rgba(0,0,0,0)',
                                       font_color='#e2e8f0')
                st.plotly_chart(fig_corr, use_container_width=True)

    st.divider()
    st.subheader("Random Forest Feature Importance (SHAP)")
    _shap = load_shap_importances_cached()
    if not _shap.empty:
        _shap_sorted = _shap.sort_values("mean_abs_shap")
        fig_imp = px.bar(_shap_sorted, x="mean_abs_shap", y="feature",
                         title="Random Forest Feature Importance "
                               "(SHAP, class 1)",
                         orientation='h', color_discrete_sequence=["#3b82f6"])
        fig_imp.update_layout(**_pd)
        st.plotly_chart(fig_imp, use_container_width=True)
    elif not _adf.empty:
        feature_cols = ['after_hours_ratio', 'login_count', 'unique_pcs',
                        'email_count', 'total_logins', 'total_attachments']
        available = [f for f in feature_cols if f in _adf.columns]
        if available:
            importance = _adf[available].corrwith(_adf['risk_score']).abs().sort_values(ascending=True)
            fig_imp    = px.bar(importance,
                                title="Feature-Risk Correlation (fallback "
                                      "- SHAP file not found)",
                                orientation='h',
                                color_discrete_sequence=["#3b82f6"])
            fig_imp.update_layout(**_pd)
            st.plotly_chart(fig_imp, use_container_width=True)


# ── TAB 4: ANALYSIS ──
with tab4:
    st.subheader("🔍 Why High Risk?")
    high_risk_users = df_sorted[df_sorted.final_risk >= 2]

    if not high_risk_users.empty:
        for _, user in high_risk_users.head(5).iterrows():
            with st.expander(f"User: {user['user']} (Risk: {user['final_risk']})"):
                reasons = []
                if user.get('after_hours_ratio', 0) > 0.5: reasons.append("High after-hours activity")
                if user.get('multi_pc_flag', 0) == 1:      reasons.append("Multiple PC access")
                if user.get('email_anomaly', 0) == 1:      reasons.append("Unusual email pattern")
                if user.get('high_activity', 0) == 1:      reasons.append("High login activity")
                if 'total_logins' in user.index and 'total_logins' in df.columns:
                    if user.get('total_logins', 0) > df['total_logins'].quantile(0.85):
                        reasons.append("Above 85th percentile logins")
                for r in (reasons or ["Multiple factors combined"]):
                    st.markdown(f"- {r}")

    st.divider()
    st.subheader("💡 Recommendations")
    st.markdown("""
    - **High Risk**: Immediate investigation required
    - **Medium Risk**: Monitor for 7 days
    - **Low Risk**: Continue monitoring
    """)

    st.divider()
    st.subheader("🎯 Attack Simulation")
    from simulator import get_attack_types_list, get_severity_color, ATTACK_TYPES

    attack_types   = get_attack_types_list()
    attack_options = {at["name"]: at["type"] for at in attack_types}
    attack_names   = list(attack_options.keys())

    col1, col2 = st.columns([2, 1])
    with col1:
        selected_attack = st.selectbox("Select Attack Type", options=attack_names, key="attack_type_select")
        if selected_attack:
            attack_key  = attack_options[selected_attack]
            attack_info = next(at for at in attack_types if at["type"] == attack_key)
            sev_color   = get_severity_color(attack_info["severity"])
            st.markdown(
                f"<div style='padding:10px;border-left:4px solid {sev_color};"
                f"background:rgba(0,0,0,0.25);border-radius:4px;margin:10px 0;'>"
                f"<strong style='color:{sev_color};'>{attack_info['severity']}</strong>"
                f"<p style='margin:5px 0 0;color:#94a3b8;'>{attack_info['description']}</p>"
                f"</div>",
                unsafe_allow_html=True
            )

    with col2:
        st.markdown("###")
        if st.button("Execute Attack", type="primary", use_container_width=True, key="sim_attack"):
            attack_type_key           = attack_options[selected_attack]
            df_attack, attack_details = simulate_attack(df.copy(), attack_type=attack_type_key)
            df_attack = recalculate_risk(df_attack, high_threshold, med_threshold)
            st.session_state.df = df_attack
            if 'attack_history' not in st.session_state:
                st.session_state.attack_history = []
            st.session_state.attack_history.append(attack_details)
            st.session_state['last_attack'] = attack_details
            st.session_state['_baseline_hash'] = None  # force baseline rebuild
            st.rerun()

    # ── Attack alert banner (only shown immediately after an attack) ──
    alert_placeholder = st.empty()
    last_attack = st.session_state.get('last_attack')
    if last_attack:
        sev_color = get_severity_color(last_attack['severity'])
        with alert_placeholder.container():
            st.markdown(
                f"<div style='background:{sev_color}20;border:2px solid {sev_color};"
                f"border-radius:10px;padding:15px;margin:10px 0;'>"
                f"<strong style='color:{sev_color};font-size:16px;'>⚠ ATTACK SIMULATED: {last_attack['name']}</strong>"
                f"<p style='margin:5px 0 0;'>User: <strong>{last_attack['user']}</strong> · "
                f"Severity: <strong style='color:{sev_color};'>{last_attack['severity']}</strong></p>"
                f"</div>",
                unsafe_allow_html=True
            )

    # ── Attack History ──
    st.markdown("### Attack History")
    if 'attack_history' not in st.session_state:
        st.session_state.attack_history = []

    # Use a versioned container key so clearing fully wipes the section
    history_version = st.session_state.get('attack_history_version', 0)

    with st.container(key=f"attack_history_{history_version}"):
        if st.session_state.attack_history:
            for attack in reversed(st.session_state.attack_history[-5:]):
                sev_color = get_severity_color(attack['severity'])
                with st.expander(f"ATTACK: {attack['name']} — {attack['user']} ({attack['severity']})"):
                    st.markdown(
                        f"<p><strong>Type:</strong> {attack['name']}</p>"
                        f"<p><strong>User:</strong> {attack['user']}</p>"
                        f"<p><strong>Severity:</strong> <span style='color:{sev_color};'>{attack['severity']}</span></p>"
                        f"<p><strong>Time:</strong> {attack['timestamp']}</p>",
                        unsafe_allow_html=True
                    )
                    if attack.get('changes'):
                        changes_data = [
                            {"Feature": k,
                             "Before": round(v['before'], 2) if isinstance(v.get('before'), (int, float)) else v.get('before'),
                             "After":  round(v['after'],  2) if isinstance(v.get('after'),  (int, float)) else v.get('after')}
                            for k, v in attack['changes'].items()
                            if isinstance(v, dict) and 'before' in v
                        ]
                        if changes_data:
                            render_soc_table(pd.DataFrame(changes_data), height=200)

            col_btn1, col_btn2 = st.columns([1, 4])
            with col_btn1:
                if st.button("🗑 Clear History", key="clear_attacks", type="secondary"):
                    st.session_state.attack_history = []
                    st.session_state.pop('last_attack', None)
                    # Bump version so container key changes → full DOM replacement
                    st.session_state['attack_history_version'] = history_version + 1
                    st.rerun()
        else:
            st.info("No attacks simulated yet. Select an attack type and click 'Execute Attack'.")


# ── TAB 5: SETTINGS ──
with tab5:
    st.subheader("⚙️ System Settings")
    col1, col2 = st.columns(2)
    with col1:
        st.markdown("#### Risk Weights")
        st.slider("After Hours",  0.5, 3.0, 2.5, key="w1")
        st.slider("Login Count",  0.5, 3.0, 2.0, key="w2")
        st.slider("Unique PCs",   0.5, 3.0, 1.8, key="w3")
        st.slider("Email Count",  0.5, 3.0, 1.5, key="w4")
    with col2:
        st.markdown("#### Detection Settings")
        st.slider("Anomaly Threshold",  0.70, 0.99, 0.85, key="d1")
        st.slider("Profile Confidence", 0.0,  1.0,  0.3,  key="d2")
        st.slider("Z-Score",            1.0,  3.0,  2.0,  key="d3")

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

if not df.empty:
    time.sleep(10)
    st.rerun()
