import json, os
from collections import Counter
import pandas as pd
import streamlit as st

st.set_page_config(page_title="CodeAlpha NIDS Dashboard", layout="wide")
st.title("CodeAlpha — Network Intrusion Detection Dashboard")
path = os.getenv("EVE_JSON", "/var/log/suricata/eve.json")
st.caption(f"Log source: {path}")
alerts=[]
try:
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                e=json.loads(line)
                if e.get("event_type")=="alert": alerts.append(e)
            except json.JSONDecodeError: pass
except OSError:
    st.warning("Log file unavailable. Set EVE_JSON to a sample or existing EVE log.")

if alerts:
    rows=[]
    for e in alerts:
        a=e.get("alert",{})
        rows.append({"Time":e.get("timestamp",""),"Signature":a.get("signature",""),"Severity":a.get("severity",""),"Source":e.get("src_ip",""),"Source Port":e.get("src_port",""),"Destination":e.get("dest_ip",""),"Destination Port":e.get("dest_port",""),"Protocol":e.get("proto","")})
    df=pd.DataFrame(rows)
    c1,c2,c3=st.columns(3)
    c1.metric("Total alerts",len(df)); c2.metric("Unique signatures",df["Signature"].nunique()); c3.metric("Source IPs",df["Source"].nunique())
    st.subheader("Alert signatures")
    st.bar_chart(df["Signature"].value_counts())
    st.subheader("Events")
    st.dataframe(df, use_container_width=True)
    st.download_button("Download alert CSV",df.to_csv(index=False),"nids_alerts.csv","text/csv")
else:
    st.info("No alert events loaded. Generate or select EVE JSON alert logs to populate the dashboard.")
