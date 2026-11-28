"""Web interface for the Email Risk Analyzer.  Run with:  python -m streamlit run app.py"""
import json
import os
import tempfile

import streamlit as st

from analyzer import analyze, analyze_eml

st.set_page_config(page_title="Email Risk Analyzer", page_icon="🛡️")
st.title("🛡️ Email Risk Analyzer")
st.caption("Everything runs on your own computer. Your emails are not sent anywhere.")

tab_paste, tab_file = st.tabs(["Paste text", "Upload .eml file"])
result = None

with tab_paste:
    text = st.text_area("Paste the email content here", height=250)
    if st.button("Analyze text", type="primary") and text.strip():
        result = analyze(text)

with tab_file:
    uploaded = st.file_uploader("Drop an .eml file (Gmail: ⋮ > Download message)", type=["eml"])
    if uploaded is not None and result is None:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".eml") as tmp:
            tmp.write(uploaded.getvalue())
            path = tmp.name
        try:
            result = analyze_eml(path)
        finally:
            os.remove(path)

if result is not None:
    st.divider()
    message = f"Risk level: {result.level}   (score {result.score})"
    if result.level == "HIGH":
        st.error("🚨 " + message)
    elif result.level == "MEDIUM":
        st.warning("⚠️ " + message)
    else:
        st.success("✅ " + message)

    st.progress(min(result.score / 12, 1.0))

    if result.findings:
        st.subheader("Findings")
        for f in sorted(result.findings, key=lambda x: -x.points):
            st.markdown(f"**+{f.points}** &nbsp; {f.message}")
            if f.evidence:
                st.caption(f.evidence)
    else:
        st.info("No obvious suspicious patterns detected.")

    st.download_button("Download report (JSON)", json.dumps(result.to_dict(), indent=2),
                       file_name="risk_report.json", mime="application/json")
    st.caption("This is a heuristic tool. It can miss scams and flag safe mail.")
