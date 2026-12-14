
import streamlit as st


def display_security_alerts(ai_df):

    suspicious = ai_df[
        ai_df["traffic_status"] == "Anomalous"
    ].copy()

    total = len(ai_df)
    count = len(suspicious)

    rate = (count / total * 100) if total else 0

    st.divider()

    st.header("🚨 Security Monitoring")

    col1, col2, col3 = st.columns(3)

    col1.metric("Packets Inspected", total)
    col2.metric("Security Alerts", count)
    col3.metric("Anomaly Rate", f"{rate:.2f}%")

    if count > 0:
        st.warning(
            f"{count} unusual packets require investigation."
        )

        st.subheader("Security Alert Log")

        alerts = suspicious[
            [
                "packet_id",
                "source_ip",
                "destination_ip",
                "protocol",
                "anomaly_score"
            ]
        ].copy()

        alerts["alert_type"] = "Network Anomaly"
        alerts["status"] = "Review Required"

        alerts = alerts.sort_values(
            "anomaly_score",
            ascending=False
        )

        st.dataframe(alerts, hide_index=True)

        st.download_button(
            label="Download Security Alert Report",
            data=alerts.to_csv(index=False),
            file_name="security_alerts.csv",
            mime="text/csv"
        )

    else:
        st.success("No anomalies flagged by the model.")

    st.download_button(
        label="Download Complete AI Report",
        data=ai_df.to_csv(index=False),
        file_name="netsentinel_ai_report.csv",
        mime="text/csv"
    )
