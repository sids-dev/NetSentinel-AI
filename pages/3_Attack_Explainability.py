
import streamlit as st
import pandas as pd
import plotly.express as px
import hashlib

from shap_explainer import explain_prediction
from ui_styles import apply_custom_styles


st.set_page_config(
    page_title="NetSentinel AI - Attack Explainability",
    page_icon="🧠",
    layout="wide"
)

apply_custom_styles()

st.title("🧠 Individual Attack Explainability")

st.caption(
    "Understand individual Random Forest predictions "
    "using SHAP feature contributions."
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

    try:

        signature = hashlib.sha256(
            uploaded_file.getvalue()
        ).hexdigest()

        if st.session_state.get("shap_signature") != signature:

            st.session_state.shap_signature = signature
            st.session_state.shap_result = None

        df = pd.read_csv(uploaded_file)

        if df.empty:
            st.warning("The uploaded dataset is empty.")
            st.stop()

        st.success("Demo dataset loaded!" if demo_mode else "Dataset uploaded successfully!")

        st.metric("Available Network Flows", len(df))

        row_index = st.number_input(
            "Select Network Flow Row",
            min_value=0,
            max_value=len(df) - 1,
            value=0,
            step=1
        )

        row_index = int(row_index)

        st.subheader("Selected Network Flow")

        st.dataframe(
            df.iloc[[row_index]],
            use_container_width=True
        )

        if st.session_state.get("shap_row") != row_index:

            st.session_state.shap_row = row_index
            st.session_state.shap_result = None

        if st.button("Explain Prediction"):

            st.session_state.shap_result = None

            with st.spinner("Calculating SHAP values..."):

                st.session_state.shap_result = (
                    explain_prediction(df, row_index)
                )

        result = st.session_state.get("shap_result")

        if result is not None:

            st.divider()

            st.subheader("Prediction Summary")

            c1, c2, c3 = st.columns(3)

            c1.metric(
                "Prediction",
                result["prediction"]
            )

            c2.metric(
                "Attack Probability",
                f"{result['attack_probability']:.2%}"
            )

            c3.metric(
                "Baseline Probability",
                f"{result['base_value']:.2%}"
            )

            if result["prediction"] == "Attack":

                st.warning(
                    "The model predicts this flow "
                    "as attack traffic."
                )

            else:

                st.success(
                    "The model predicts this flow "
                    "as normal traffic."
                )

            st.subheader("SHAP Explanation Verification")

            if result["additivity_verified"]:

                st.success(
                    "SHAP contributions successfully "
                    "reconstruct the model prediction."
                )

            else:

                st.warning(
                    "SHAP reconstruction verification failed."
                )

            st.metric(
                "Reconstructed Probability",
                f"{result['reconstructed_probability']:.2%}"
            )

            st.divider()

            st.subheader("Feature Contribution Analysis")

            features = result["features"]

            top_n = st.slider(
                "Number of contributing features",
                min_value=5,
                max_value=30,
                value=15
            )

            top_features = features.head(top_n).copy()

            top_features["contribution_pp"] = (
                top_features["shap_value"] * 100
            )

            fig = px.bar(
                top_features,
                x="contribution_pp",
                y="feature",
                orientation="h",
                color="contribution",
                template="plotly_dark",
                color_discrete_map={
                    "Towards Attack": "#EF553B",
                    "Towards Normal": "#00E5A0",
                    "Neutral": "#94A3B8"
                },
                labels={
                    "contribution_pp": "Contribution (percentage points)",
                    "feature": "Network Feature",
                    "contribution": "Direction"
                },
                title="Individual SHAP Feature Contributions"
            )

            fig.update_layout(
                yaxis={
                    "categoryorder": "array",
                    "categoryarray": (
                        top_features["feature"]
                        .tolist()[::-1]
                    )
                },
                height=600
            )

            fig.add_vline(
                x=0,
                line_dash="dash",
                line_color="white"
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

            st.caption(
                "Red: increases attack probability. "
                "Green: decreases attack probability."
            )

            st.divider()

            st.subheader("Detailed Explanation Report")

            st.dataframe(
                features,
                use_container_width=True,
                hide_index=True
            )

            report = features.copy()

            report.insert(0, "flow_row", row_index)

            report["prediction"] = result["prediction"]

            report["attack_probability"] = (
                result["attack_probability"]
            )

            report["baseline_probability"] = (
                result["base_value"]
            )

            report["additivity_verified"] = (
                result["additivity_verified"]
            )

            st.download_button(
                "Download SHAP Explanation Report",
                data=report.to_csv(index=False),
                file_name=f"shap_flow_{row_index}_report.csv",
                mime="text/csv"
            )

            st.info(
                "SHAP explains model behavior. "
                "It does not establish the actual cause "
                "of a network attack."
            )

    except Exception as e:

        st.error(f"Explainability failed: {e}")

else:

    st.info(
        "Upload a compatible network flow CSV "
        "to explain individual predictions."
    )

st.divider()

st.caption(
    "NetSentinel AI | Random Forest | SHAP Explainability"
)

