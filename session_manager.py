
import streamlit as st
import pandas as pd
import hashlib

from ai_engine import detect_anomalies


def get_data_signature(df, contamination):

    data = pd.util.hash_pandas_object(
        df, index=True
    ).values.tobytes()

    return hashlib.sha256(
        data + str(contamination).encode()
    ).hexdigest()


def initialize_session():

    if "ai_results" not in st.session_state:
        st.session_state.ai_results = None

    if "ai_signature" not in st.session_state:
        st.session_state.ai_signature = None


def manage_ai_analysis(df, contamination):

    initialize_session()

    signature = get_data_signature(df, contamination)

    if st.session_state.ai_signature != signature:
        st.session_state.ai_results = None
        st.session_state.ai_signature = signature

    if st.button("Run AI Analysis", key="run_ai"):

        try:
            with st.spinner("Analyzing network traffic..."):

                st.session_state.ai_results = detect_anomalies(
                    df, contamination
                )

        except Exception as e:
            st.session_state.ai_results = None
            st.error(f"AI analysis failed: {e}")

    return st.session_state.ai_results
