
import streamlit as st


def apply_custom_styles():

    st.markdown("""
    <style>

    .stApp {
        background-color: #080D17;
    }

    [data-testid="stSidebar"] {
        background-color: #111C2E;
        border-right: 1px solid #243247;
    }

    [data-testid="stMetric"] {
        background-color: #111C2E;
        border: 1px solid #243247;
        border-radius: 12px;
        padding: 20px;
    }

    [data-testid="stMetric"]:hover {
        border-color: #00E5A0;
        box-shadow: 0 0 15px #00E5A020;
        transition: 0.3s;
    }

    [data-testid="stMetricValue"] {
        color: #00E5A0;
        font-weight: 700;
    }

    h1 {
        color: #00E5A0 !important;
        font-weight: 800 !important;
        letter-spacing: 1px;
    }

    h2, h3 {
        color: #E2E8F0 !important;
    }

    .stButton > button {
        background-color: #00E5A0;
        color: #080D17;
        border: none;
        border-radius: 8px;
        font-weight: 700;
        padding: 10px 24px;
    }

    .stButton > button:hover {
        background-color: #00B880;
        color: white;
        box-shadow: 0 0 15px #00E5A040;
    }

    [data-testid="stFileUploader"] {
        border: 1px dashed #334155;
        border-radius: 10px;
        padding: 10px;
    }

    </style>
    """, unsafe_allow_html=True)
