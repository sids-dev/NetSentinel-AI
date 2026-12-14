
import streamlit as st
import plotly.express as px
import pandas as pd

from model_explainability import get_feature_importance
from ui_styles import apply_custom_styles

st.set_page_config(
    page_title="NetSentinel AI - Model Performance",
    page_icon="📊",
    layout="wide"
)

apply_custom_styles()

st.title("📊 Model Performance & Explainability")
st.caption("Random Forest Intrusion Detection Model")

st.divider()

st.subheader("Model Performance Metrics")

c1, c2, c3, c4 = st.columns(4)

c1.metric("Accuracy", "90.62%")
c2.metric("Precision", "87.49%")
c3.metric("Recall", "96.81%")
c4.metric("F1-Score", "91.91%")

st.caption("Recorded UNSW-NB15 test benchmark")

st.divider()

st.subheader("Model Information")

c1, c2, c3 = st.columns(3)

c1.metric("Training Records", "175,341")
c2.metric("Testing Records", "82,332")
c3.metric("Training Time", "36.18 sec")

c4, c5, c6 = st.columns(3)

c4.metric("Decision Trees", "100")
c5.metric("Input Features", "42")
c6.metric("Transformed Features", "194")

st.divider()

st.subheader("Attack Detection Performance")

attack_data = pd.DataFrame({
    "Status": ["Detected Attacks", "Missed Attacks"],
    "Count": [43888, 1444]
})

fig = px.pie(
    attack_data,
    names="Status",
    values="Count",
    hole=0.6,
    template="plotly_dark",
    color="Status",
    color_discrete_map={
        "Detected Attacks": "#00E5A0",
        "Missed Attacks": "#EF553B"
    }
)

st.plotly_chart(fig, use_container_width=True)

st.divider()

st.subheader("🧠 Explainable AI - Feature Importance")

try:

    importance = get_feature_importance()

    top_n = st.slider(
        "Number of features to display",
        min_value=5,
        max_value=30,
        value=15
    )

    top_features = importance.head(top_n)

    fig2 = px.bar(
        top_features,
        x="importance_percentage",
        y="feature",
        orientation="h",
        title="Most Important Network Features",
        template="plotly_dark",
        color="importance_percentage",
        color_continuous_scale="Teal",
        labels={
            "importance_percentage": "Importance (%)",
            "feature": "Network Feature"
        }
    )

    fig2.update_layout(
        yaxis={"categoryorder": "total ascending"},
        height=600
    )

    st.plotly_chart(fig2, use_container_width=True)

    st.subheader("Feature Importance Table")

    st.dataframe(
        importance,
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "Download Feature Importance Report",
        data=importance.to_csv(index=False),
        file_name="feature_importance_report.csv",
        mime="text/csv"
    )

    st.info(
        "Feature importance describes global model "
        "behavior, not individual prediction causes."
    )

except Exception as e:

    st.error(f"Explainability error: {e}")

st.divider()

st.caption(
    "NetSentinel AI | Model Performance | Explainable AI"
)
