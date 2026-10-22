"""
dashboard/app.py
--------------------
Streamlit dashboard for the cyber-attack-graph project. Talks to the
FastAPI backend (api/main.py) over HTTP so the dashboard stays a thin
presentation layer.

Run with:
    streamlit run dashboard/app.py

Env:
    API_BASE_URL (default: http://localhost:8000)
"""

import os
import requests
import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
import networkx as nx

API_BASE = os.getenv("API_BASE_URL", "http://localhost:8000")

st.set_page_config(page_title="Cyber Attack Graph", layout="wide", page_icon="🛡️")


def api_get(path: str, params: dict = None):
    try:
        r = requests.get(f"{API_BASE}{path}", params=params, timeout=30)
        r.raise_for_status()
        return r.json()
    except requests.exceptions.RequestException as e:
        st.error(f"API error calling {path}: {e}")
        return None


def api_post(path: str, json_body: dict = None):
    try:
        r = requests.post(f"{API_BASE}{path}", json=json_body, timeout=60)
        r.raise_for_status()
        return r.json()
    except requests.exceptions.RequestException as e:
        st.error(f"API error calling {path}: {e}")
        return None


st.title("🛡️ Cyber Attack Graph Dashboard")
st.caption("Neo4j-backed attack graph · centrality & risk analysis · DNN compromise prediction · LLM querying")

with st.sidebar:
    st.header("⚙️ Admin")
    if st.button("Initialize schema"):
        result = api_post("/admin/init-schema")
        if result:
            st.success(result.get("status"))
    if st.button("Run full ingestion"):
        with st.spinner("Ingesting CSVs into Neo4j..."):
            result = api_post("/admin/ingest")
        if result:
            st.success("Ingested")
            st.json(result)
    if st.button("Train DNN risk model"):
        with st.spinner("Training..."):
            result = api_post("/ml/train")
        if result:
            st.success("Training complete")
            st.json(result.get("metrics", {}))
    st.divider()
    st.caption(f"API: {API_BASE}")

tabs = st.tabs(
    [
        "Overview",
        "Network Graph",
        "Attack Paths",
        "Hospital Security",
        "Risk Scores",
        "Centrality",
        "DNN Predictions",
        "Ask the Graph (LLM)",
    ]
)

# ------------------------------------------------------------- Overview
with tabs[0]:
    st.subheader("Attack Surface Overview")
    surface = api_get("/analysis/attack-surface")
    if surface:
        col1, col2 = st.columns(2)
        with col1:
            st.metric("Internet→Critical attack routes", surface.get("num_attack_routes", 0))
            exposed = surface.get("exposed_critical_assets", [])
            st.write("**Exposed critical/high assets**")
            if exposed:
                st.dataframe(pd.DataFrame(exposed), use_container_width=True)
            else:
                st.info("No exposed critical assets found (or graph not ingested yet).")
        with col2:
            paths = surface.get("internet_to_critical_paths", [])
            st.write("**Routes from the internet to critical assets**")
            if paths:
                st.dataframe(pd.DataFrame(paths), use_container_width=True)
            else:
                st.info("No routes found.")

    assets = api_get("/assets")
    if assets:
        st.write("**All assets**")
        st.dataframe(pd.DataFrame(assets), use_container_width=True)

# --------------------------------------------------------- Network Graph
with tabs[1]:
    st.subheader("Network Topology")
    assets = api_get("/assets") or []
    degree_data = api_get("/analysis/centrality/degree") or []

    if assets:
        # Build a simple force-directed layout with networkx + plotly
        g = nx.Graph()
        for a in assets:
            g.add_node(a["asset_id"], **a)

        # pull connectivity via degree endpoint's implied edges is not enough;
        # fetch shortest-path-free raw edges through a lightweight call pattern:
        # (dashboard keeps this simple — uses degree count only for sizing)
        deg_map = {d["asset_id"]: d["degree"] for d in degree_data}

        pos = nx.spring_layout(g, seed=42) if g.number_of_nodes() else {}
        node_x = [pos[n][0] for n in g.nodes()] if pos else []
        node_y = [pos[n][1] for n in g.nodes()] if pos else []
        node_text = [
            f"{n} ({g.nodes[n].get('hostname')}) — degree {deg_map.get(n, 0)}" for n in g.nodes()
        ]
        node_size = [10 + 4 * deg_map.get(n, 0) for n in g.nodes()]
        node_color = [
            {"critical": "red", "high": "orange", "medium": "gold", "low": "green"}.get(
                g.nodes[n].get("criticality"), "gray"
            )
            for n in g.nodes()
        ]

        fig = go.Figure(
            data=[
                go.Scatter(
                    x=node_x,
                    y=node_y,
                    mode="markers+text",
                    text=list(g.nodes()),
                    textposition="top center",
                    hovertext=node_text,
                    hoverinfo="text",
                    marker=dict(size=node_size, color=node_color, line=dict(width=1, color="black")),
                )
            ]
        )
        fig.update_layout(showlegend=False, height=600, margin=dict(l=10, r=10, t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)
        st.caption("Node size = connectivity degree · color = criticality (red=critical, orange=high, gold=medium, green=low)")
    else:
        st.info("No assets found — run ingestion first.")

# ----------------------------------------------------------- Attack Paths
with tabs[2]:
    st.subheader("Attack Path Explorer")
    assets = api_get("/assets") or []
    ids = [a["asset_id"] + " — " + a["hostname"] for a in assets]
    id_map = {a["asset_id"] + " — " + a["hostname"]: a["asset_id"] for a in assets}

    col1, col2, col3 = st.columns(3)
    with col1:
        start_sel = st.selectbox("Start asset", ids, index=0 if ids else None, key="start_asset")
    with col2:
        end_sel = st.selectbox("End asset", ids, index=min(3, len(ids) - 1) if ids else None, key="end_asset")
    with col3:
        max_hops = st.slider("Max hops", 1, 10, 6)

    if st.button("Find shortest path") and ids:
        start_id, end_id = id_map[start_sel], id_map[end_sel]
        result = api_post("/analysis/shortest-path", {"start_id": start_id, "end_id": end_id})
        if result:
            if result.get("found", True) and result.get("path_hostnames"):
                st.success(" → ".join(result.get("path_hostnames", [])))
                st.json(result)
            else:
                st.warning(result.get("message", "No path found between selected assets."))

    if st.button("Find all paths (ranked by risk)") and ids:
        start_id, end_id = id_map[start_sel], id_map[end_sel]
        result = api_post(
            "/analysis/all-paths",
            {"start_id": start_id, "end_id": end_id, "max_hops": max_hops},
        )
        if result:
            st.dataframe(pd.DataFrame(result), use_container_width=True)

# -------------------------------------------------------- Hospital Security
with tabs[3]:
    st.subheader("🏥 Hospital Infrastructure Cyber Attack Analysis")
    st.caption("Entry-point to critical asset routes (EHR, Radiology, Pharmacy), choke-point analysis, and patch simulation.")
    
    sub1, sub2, sub3, sub4 = st.tabs(
        ["Hospital Attack Paths", "Choke Points", "Patch Simulation", "Optimal Remediation Planner"]
    )
    
    with sub1:
        st.write("**Paths to Critical Hospital Assets (Probability Weighted)**")
        max_h = st.slider("Max hops search limit", 1, 10, 6, key="hosp_max_hops")
        if st.button("Load Hospital Attack Paths"):
            paths = api_get("/hospital/attack-paths", params={"max_hops": max_h})
            if paths:
                st.dataframe(pd.DataFrame(paths), use_container_width=True)
                for p in paths[:3]:
                    st.info(f"Route: {' -> '.join(p['path_hostnames'])} | Weight: {p['path_weight']} | Probability: {p['path_probability']*100:.4f}%")
            else:
                st.warning("No hospital attack paths found.")
                
    with sub2:
        st.write("**Hospital Infrastructure Choke Points**")
        if st.button("Identify Choke Points"):
            choke = api_get("/hospital/choke-points")
            if choke:
                c1, c2 = st.columns(2)
                with c1:
                    st.write("**Asset Choke Points**")
                    st.dataframe(pd.DataFrame(choke.get("asset_choke_points", [])), use_container_width=True)
                with c2:
                    st.write("**Vulnerability Choke Points**")
                    st.dataframe(pd.DataFrame(choke.get("cve_choke_points", [])), use_container_width=True)
            else:
                st.warning("No choke point data.")
                
    with sub3:
        st.write("**Patch Simulation (Non-Destructive What-If)**")
        cve_input = st.text_input("Enter CVE ID to simulate patching", value="CVE-2021-44228")
        if st.button("Simulate Patch"):
            sim_res = api_post(f"/hospital/simulate-patch/{cve_input.strip()}")
            if sim_res:
                st.json(sim_res)

    with sub4:
        st.write("**🎯 Optimal Multi-Vulnerability Remediation Planner (Budget-Constrained)**")
        st.caption("Greedy Maximum Marginal Coverage algorithm to select the optimal K patches blocking the most attack trajectories.")

        col_b1, col_b2 = st.columns(2)
        with col_b1:
            budget_k = st.slider("Remediation Budget K (Max CVE patches)", min_value=1, max_value=10, value=3, key="rem_budget_k")
        with col_b2:
            rem_hops = st.slider("Attack Path Search Depth (Max Hops)", min_value=1, max_value=10, value=6, key="rem_hops")

        if st.button("Compute Optimal Remediation Plan", key="btn_compute_remediation"):
            with st.spinner("Analyzing attack paths and computing greedy maximum coverage..."):
                plan = api_post("/hospital/optimal-remediation", {"budget": budget_k, "max_hops": rem_hops})

            if plan:
                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Baseline Paths", plan.get("baseline_paths_count", 0))
                m2.metric("Paths Blocked", plan.get("blocked_paths_count", 0), delta=f"{plan.get('coverage_percentage', 0.0)}% coverage")
                m3.metric("Residual Paths", plan.get("residual_paths_count", 0))
                m4.metric("Budget Utilized", f"{plan.get('effective_budget', 0)} / {plan.get('requested_budget', budget_k)}")

                recs = plan.get("recommended_remediations", [])
                if recs:
                    st.write("### 📋 Recommended Remediation Order")
                    df_recs = pd.DataFrame(recs)
                    st.dataframe(
                        df_recs[["rank", "cve_id", "newly_blocked_paths_count", "cumulative_coverage_percentage", "cvss_score", "in_kev", "affected_assets", "reason"]],
                        use_container_width=True,
                    )

                    fig_rem = px.bar(
                        df_recs,
                        x="cve_id",
                        y="newly_blocked_paths_count",
                        color="cvss_score",
                        text="newly_blocked_paths_count",
                        title="Marginal Attack Paths Neutralized by Each Selected Patch",
                        labels={"newly_blocked_paths_count": "Newly Blocked Paths", "cve_id": "Vulnerability (CVE)"},
                    )
                    st.plotly_chart(fig_rem, use_container_width=True)
                else:
                    st.info("No patch recommendations found (no attack paths or candidate vulnerabilities exist).")

                residuals = plan.get("residual_paths", [])
                if residuals:
                    with st.expander(f"⚠️ View Residual Attack Paths ({len(residuals)} remaining)"):
                        st.dataframe(pd.DataFrame(residuals), use_container_width=True)
                else:
                    st.success("🎉 All analyzed attack paths are completely neutralized under this remediation budget!")

                st.caption(
                    "ℹ️ **Algorithmic Note**: Maximum coverage is NP-hard. This feature uses a Greedy Maximum Marginal Coverage "
                    "approximation with a theoretical guarantee of at least 63.2% (1 - 1/e) of optimal coverage. "
                    "This is an in-memory decision-support simulation that does not alter production data."
                )
            else:
                st.error("Could not obtain remediation plan from API. Verify the FastAPI backend is running.")

# ------------------------------------------------------------- Risk Scores
with tabs[4]:
    st.subheader("Composite Risk Scores")
    scores = api_get("/analysis/risk-scores")
    if scores:
        df = pd.DataFrame(scores)
        st.dataframe(df.drop(columns=["components"]), use_container_width=True)
        fig = px.bar(
            df.head(15),
            x="asset_id",
            y="risk_score",
            color="criticality",
            title="Top assets by composite risk score",
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No risk score data — run ingestion first.")

    st.subheader("Top Critical Assets (risk + centrality blend)")
    top_n = st.slider("Top N", 3, 20, 10)
    critical = api_get("/analysis/critical-assets", params={"top_n": top_n})
    if critical:
        st.dataframe(pd.DataFrame(critical), use_container_width=True)

# ------------------------------------------------------------- Centrality
with tabs[5]:
    st.subheader("Graph Centrality")
    c1, c2 = st.columns(2)
    with c1:
        st.write("**PageRank** (structural importance)")
        pr = api_get("/analysis/centrality/pagerank")
        if pr:
            st.dataframe(pd.DataFrame(pr), use_container_width=True)
    with c2:
        st.write("**Betweenness** (bridge / choke-point assets)")
        bw = api_get("/analysis/centrality/betweenness")
        if bw:
            st.dataframe(pd.DataFrame(bw), use_container_width=True)

# --------------------------------------------------------- DNN Predictions
with tabs[6]:
    st.subheader("Deep Neural Network — Compromise Risk Predictions")
    st.caption("Feed-forward DNN (PyTorch) trained on graph-derived features: vulnerability posture, exposure, connectivity, and centrality.")
    preds = api_get("/ml/predict")
    if preds:
        df = pd.DataFrame(preds)
        st.dataframe(df, use_container_width=True)
        fig = px.bar(
            df.head(15),
            x="asset_id",
            y="predicted_compromise_probability",
            color="predicted_label",
            title="Predicted compromise probability by asset",
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.warning("No trained model found yet. Click **Train DNN risk model** in the sidebar first.")

# ------------------------------------------------------- Ask the Graph LLM
with tabs[7]:
    st.subheader("🤖 Ask the Attack Graph (Groq LLM)")
    st.caption("Natural language → Cypher → Neo4j → natural language answer. Requires GROQ_API_KEY on the API server.")

    question = st.text_input(
        "Ask a question about the attack graph",
        placeholder="Which internet-exposed assets have critical vulnerabilities with an exploit available?",
    )
    if st.button("Ask") and question:
        with st.spinner("Thinking..."):
            result = api_post("/llm/ask", {"question": question})
        if result:
            st.markdown("**Answer:**")
            st.write(result.get("answer"))
            with st.expander("Show generated Cypher + raw results"):
                st.code(result.get("cypher_query", ""), language="cypher")
                st.json(result.get("results", []))

    st.divider()
    st.write("**Executive risk summary**")
    if st.button("Generate executive summary"):
        with st.spinner("Analyzing top critical assets..."):
            summary = api_get("/llm/executive-summary")
        if summary:
            st.markdown(summary.get("narrative", ""))
            with st.expander("Underlying asset data"):
                st.dataframe(pd.DataFrame(summary.get("assets", [])), use_container_width=True)

    st.divider()
    st.write("**Explain a specific attack path**")
    assets = api_get("/assets") or []
    ids = [a["asset_id"] + " — " + a["hostname"] for a in assets]
    id_map = {a["asset_id"] + " — " + a["hostname"]: a["asset_id"] for a in assets}
    col1, col2 = st.columns(2)
    with col1:
        start_sel = st.selectbox("Start asset", ids, key="llm_start")
    with col2:
        end_sel = st.selectbox("End asset", ids, key="llm_end")
    if st.button("Explain this path") and ids:
        with st.spinner("Generating risk narrative..."):
            result = api_post(
                "/llm/explain-path", {"start_id": id_map[start_sel], "end_id": id_map[end_sel]}
            )
        if result:
            st.markdown(result.get("narrative", ""))
