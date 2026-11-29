"""
IDS dashboard (Streamlit)

Reads the alerts file written by the pipeline and lets you filter and
investigate alerts.

Run:
    pip install streamlit pandas
    streamlit run dashboard.py

Expected columns in alerts.csv (extra columns are fine, missing ones are
filled with defaults so the page never crashes):
    timestamp, source_ip, attack_type, severity, risk_score, reason, evidence
"""

from pathlib import Path

import pandas as pd
import streamlit as st

# Resolve the alerts file relative to the project, not the launch directory.
PROJECT_DIR = Path(__file__).resolve().parents[1]
ALERTS_PATH = PROJECT_DIR / "data" / "processed" / "alerts.csv"

EXPECTED_COLUMNS = [
    "timestamp",
    "source_ip",
    "attack_type",
    "severity",
    "risk_score",
    "reason",
    "evidence",
]
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]

st.set_page_config(page_title="Intrusion Detection Dashboard", layout="wide")


# ---------------------------------------------------------------- data helpers
def sample_alerts() -> pd.DataFrame:
    """Placeholder data so the dashboard can be tested before the pipeline runs."""
    rows = [
        ("2026-11-29 10:02:11", "192.168.1.15", "Port Scan", "High", 82,
         "Many ports probed in a short time", "120 SYN packets to 95 ports in 10s"),
        ("2026-11-29 10:05:43", "10.0.0.7", "Brute Force", "Critical", 94,
         "Repeated failed logins", "58 failed SSH logins in 2 minutes"),
        ("2026-11-29 10:09:20", "172.16.0.4", "DoS", "High", 78,
         "Abnormal traffic volume", "4,300 packets/s from a single host"),
        ("2026-11-29 10:14:02", "192.168.1.33", "Suspicious Login", "Medium", 55,
         "Login at unusual hour", "Successful login at 03:12"),
        ("2026-11-29 10:20:37", "10.0.0.21", "Port Scan", "Low", 28,
         "Few ports probed", "9 ports in 60s"),
    ]
    return pd.DataFrame(rows, columns=EXPECTED_COLUMNS)


@st.cache_data(show_spinner=False)
def load_alerts(path: str, modified_time: float) -> pd.DataFrame:
    # modified_time is only here so the cache refreshes when the file changes
    return pd.read_csv(path)


def clean(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    for col in EXPECTED_COLUMNS:
        if col not in df.columns:
            df[col] = "" if col != "risk_score" else 0
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df["risk_score"] = pd.to_numeric(df["risk_score"], errors="coerce").fillna(0)
    df["severity"] = df["severity"].astype(str).str.title()
    return df.sort_values("timestamp", ascending=False).reset_index(drop=True)


# ------------------------------------------------------------------- load data
st.title("Intrusion Detection Dashboard")

uploaded = st.sidebar.file_uploader("Load a different alerts file (CSV)", type="csv")

if uploaded is not None:
    df = clean(pd.read_csv(uploaded))
    st.sidebar.success("Showing uploaded file")
elif ALERTS_PATH.exists():
    df = clean(load_alerts(str(ALERTS_PATH), ALERTS_PATH.stat().st_mtime))
    st.sidebar.caption(f"Reading {ALERTS_PATH}")
else:
    df = clean(sample_alerts())
    st.warning(
        f"No alerts file found at `{ALERTS_PATH}`. Showing sample data. "
        "Run the pipeline to generate real alerts, or upload a CSV in the sidebar."
    )

if df.empty:
    st.info("The alerts file is empty. Run the detection pipeline on a data file first.")
    st.stop()

# --------------------------------------------------------------------- filters
st.sidebar.header("Filters")

severities = [s for s in SEVERITY_ORDER if s in set(df["severity"])] or sorted(df["severity"].unique())
sel_sev = st.sidebar.multiselect("Severity", severities, default=severities)

attack_types = sorted(df["attack_type"].astype(str).unique())
sel_attack = st.sidebar.multiselect("Attack type", attack_types, default=attack_types)

ip_query = st.sidebar.text_input("Source IP contains")

min_score = st.sidebar.slider("Minimum risk score", 0, 100, 0)

view = df[
    df["severity"].isin(sel_sev)
    & df["attack_type"].astype(str).isin(sel_attack)
    & (df["risk_score"] >= min_score)
]
if ip_query:
    view = view[view["source_ip"].astype(str).str.contains(ip_query, na=False)]

# --------------------------------------------------------------------- summary
c1, c2, c3, c4 = st.columns(4)
c1.metric("Alerts shown", len(view))
c2.metric("Critical / High", int(view["severity"].isin(["Critical", "High"]).sum()))
c3.metric("Unique source IPs", view["source_ip"].nunique())
c4.metric("Highest risk score", int(view["risk_score"].max()) if len(view) else 0)

if view.empty:
    st.info("No alerts match the current filters.")
    st.stop()

# ---------------------------------------------------------------------- charts
left, right = st.columns(2)

with left:
    st.subheader("Alerts by attack type")
    st.bar_chart(view["attack_type"].value_counts())

with right:
    st.subheader("Alerts by severity")
    sev_counts = view["severity"].value_counts().reindex(SEVERITY_ORDER).dropna()
    st.bar_chart(sev_counts)

if view["timestamp"].notna().any():
    st.subheader("Alerts over time")
    timeline = (
        view.dropna(subset=["timestamp"])
        .set_index("timestamp")
        .resample("1min")
        .size()
    )
    st.line_chart(timeline)

st.subheader("Top source IPs")
st.dataframe(
    view["source_ip"].value_counts().head(10).rename("alerts").to_frame(),
    use_container_width=True,
)

# ----------------------------------------------------------------- alerts table
st.subheader("Alerts")
table_cols = ["timestamp", "source_ip", "attack_type", "severity", "risk_score"]
st.dataframe(
    view[table_cols],
    use_container_width=True,
    hide_index=True,
    column_config={
        "risk_score": st.column_config.ProgressColumn(
            "Risk score", min_value=0, max_value=100, format="%d"
        ),
    },
)

st.download_button(
    "Download filtered alerts (CSV)",
    view.to_csv(index=False).encode("utf-8"),
    file_name="filtered_alerts.csv",
    mime="text/csv",
)

# --------------------------------------------------------------- investigation
st.subheader("Investigate an alert")
options = {
    f"{r.timestamp} | {r.source_ip} | {r.attack_type} ({r.severity})": i
    for i, r in view.iterrows()
}
choice = st.selectbox("Pick an alert", list(options.keys()))
alert = view.loc[options[choice]]

d1, d2 = st.columns(2)
with d1:
    st.markdown(f"**Source IP:** {alert['source_ip']}")
    st.markdown(f"**Attack type:** {alert['attack_type']}")
    st.markdown(f"**Severity:** {alert['severity']}")
    st.markdown(f"**Risk score:** {int(alert['risk_score'])} / 100")
with d2:
    st.markdown("**Why it was flagged**")
    st.write(alert["reason"] or "No reason recorded.")
    st.markdown("**Evidence**")
    st.write(alert["evidence"] or "No evidence recorded.")