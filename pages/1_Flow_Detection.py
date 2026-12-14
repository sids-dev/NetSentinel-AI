
import streamlit as st
import pandas as pd
import plotly.express as px
import hashlib

from flow_detector import predict_flows
from model_evaluation import evaluate_model
from ui_styles import apply_custom_styles


st.set_page_config(
    page_title="NetSentinel AI - Flow Detection",
    page_icon="🛡️",
    layout="wide"
)

apply_custom_styles()

st.title("🛡️ Flow-Level Intrusion Detection")

st.caption(
    "Powered by Random Forest Machine Learning"
)

st.subheader("📊 UNSW-NB15 Benchmark Performance")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Accuracy", "90.62%")
col2.metric("Precision", "87.49%")
col3.metric("Recall", "96.81%")
col4.metric("F1-Score", "91.91%")

st.caption(
    "Recorded performance on the designated "
    "UNSW-NB15 testing dataset."
)

st.divider()

uploaded_file = st.file_uploader(
    "Upload Network Flow CSV",
    type=["csv"]
)

demo_mode = uploaded_file is None

if demo_mode:

    from pathlib import Path
    from io import BytesIO

    demo_path = (
        Path(__file__).resolve().parent.parent
        / "samples"
        / "demo_flows.csv"
    )

    if demo_path.exists():

        uploaded_file = BytesIO(demo_path.read_bytes())

        st.info(
            "Demo Mode: Using synthetic network flows. "
            "Upload your own CSV for custom analysis."
        )

if uploaded_file is not None:

    signature = hashlib.sha256(
        uploaded_file.getvalue()
    ).hexdigest()

    if st.session_state.get("flow_signature") != signature:

        st.session_state.flow_signature = signature
        st.session_state.flow_results = None

    try:

        df = pd.read_csv(uploaded_file)

        st.success("Demo dataset loaded!" if demo_mode else "Dataset uploaded successfully!")

        st.metric("Uploaded Network Flows", len(df))

        st.dataframe(
            df.head(10),
            use_container_width=True
        )

        if st.button("Run Intrusion Detection"):

            with st.spinner("Analyzing network flows..."):

                st.session_state.flow_results = None

                st.session_state.flow_results = (
                    predict_flows(df)
                )

        results = st.session_state.get("flow_results")

        if results is not None:

            attacks = results[
                results["prediction"] == 1
            ]

            normal = results[
                results["prediction"] == 0
            ]

            st.divider()

            st.subheader("🚨 Intrusion Detection Results")

            c1, c2, c3, c4 = st.columns(4)

            c1.metric("Total Flows", len(results))
            c2.metric("Predicted Normal", len(normal))
            c3.metric("Predicted Attacks", len(attacks))

            c4.metric(
                "Predicted Attack Rate",
                f"{len(attacks) / len(results) * 100:.2f}%"
            )

            distribution = (
                results["traffic_status"]
                .value_counts()
                .reset_index()
            )

            distribution.columns = ["Status", "Flows"]

            fig = px.pie(
                distribution,
                names="Status",
                values="Flows",
                hole=0.6,
                title="Network Flow Classification",
                template="plotly_dark",
                color="Status",
                color_discrete_map={
                    "Normal": "#00CC96",
                    "Attack": "#EF553B"
                }
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

            st.subheader("Attack Probability Distribution")

            fig2 = px.histogram(
                results,
                x="attack_probability",
                nbins=30,
                title="Model Probability Estimates",
                template="plotly_dark"
            )

            st.plotly_chart(
                fig2,
                use_container_width=True
            )

            if "label" in results.columns:

                if results["label"].isin([0, 1]).all():

                    metrics = evaluate_model(
                        results["label"],
                        results["prediction"]
                    )

                    st.divider()

                    st.subheader("📈 Uploaded Dataset Evaluation")

                    m1, m2, m3, m4 = st.columns(4)

                    m1.metric(
                        "Accuracy",
                        f"{metrics['accuracy']:.2%}"
                    )

                    m2.metric(
                        "Precision",
                        f"{metrics['precision']:.2%}"
                    )

                    m3.metric(
                        "Recall",
                        f"{metrics['recall']:.2%}"
                    )

                    m4.metric(
                        "F1-Score",
                        f"{metrics['f1_score']:.2%}"
                    )

                    matrix = metrics["confusion_matrix"]

                    fig3 = px.imshow(
                        matrix,
                        x=["Normal", "Attack"],
                        y=["Normal", "Attack"],
                        text_auto=True,
                        labels={
                            "x": "Predicted Class",
                            "y": "Actual Class",
                            "color": "Flows"
                        },
                        title="Confusion Matrix",
                        color_continuous_scale="Blues"
                    )

                    st.plotly_chart(
                        fig3,
                        use_container_width=True
                    )

                    st.code(
                        metrics["classification_report"]
                    )

            st.divider()

            st.subheader("🚨 Predicted Attack Flows")

            st.dataframe(
                attacks.sort_values(
                    "attack_probability",
                    ascending=False
                ),
                use_container_width=True
            )

            st.download_button(
                "Download Attack Report",
                data=attacks.to_csv(index=False),
                file_name="flow_attack_report.csv",
                mime="text/csv"
            )

            st.download_button(
                "Download Complete Flow Report",
                data=results.to_csv(index=False),
                file_name="flow_detection_report.csv",
                mime="text/csv"
            )

    except Exception as e:

        st.error(f"Flow analysis failed: {e}")

else:

    st.info(
        "Upload a compatible network flow CSV "
        "to begin intrusion detection."
    )

st.divider()

st.caption(
    "NetSentinel AI | Random Forest | "
    "Flow-Level Intrusion Detection"
)

