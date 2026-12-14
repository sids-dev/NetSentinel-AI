
# 🛡️ NetSentinel AI

### AI-Powered Network Traffic Analysis & Intrusion Detection System

NetSentinel AI is a network security analytics platform that combines C++ packet processing, machine learning and Explainable AI to identify suspicious network traffic and visualize security insights through an interactive dashboard.

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![C++](https://img.shields.io/badge/C++17-00599C?logo=cplusplus)
![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?logo=streamlit)
![Machine Learning](https://img.shields.io/badge/Machine%20Learning-Scikit--learn-orange)
![XAI](https://img.shields.io/badge/Explainable%20AI-SHAP-purple)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Launch%20App-brightgreen?logo=streamlit)](https://netsentinellabs.streamlit.app)

## Key Features

- Independent C++17 packet analysis engine.
- Offline PCAP file processing and CSV generation.
- Interactive network traffic visualization.
- Unsupervised anomaly detection using Isolation Forest.
- Supervised intrusion detection using Random Forest.
- Individual prediction explanations using SHAP.
- Global model feature importance analysis.
- Automated security alerts and downloadable reports.
- Synthetic network traffic generation.
- Automated machine learning tests.

## System Architecture

```mermaid
flowchart TD
    A[PCAP File] --> B[C++ Packet Analyzer]
    B --> C[Packet CSV]
    C --> D[Isolation Forest]
    D --> E[Security Alerts]
    F[Network Flow CSV] --> G[Data Preprocessing]
    G --> H[Random Forest]
    H --> I[SHAP Explainability]
    E --> J[Streamlit Dashboard]
    I --> J
    J --> K[Downloadable Reports]
```

## Machine Learning Performance

The supervised Random Forest model was trained and evaluated using the official UNSW-NB15 training and testing datasets.

| Evaluation Metric | Result |
|---|---:|
| Accuracy | 90.62% |
| Precision | 87.49% |
| Recall | 96.81% |
| F1 Score | 91.91% |
| Training Records | 175,341 |
| Testing Records | 82,332 |

These benchmark results apply to the supervised flow classification model, not the packet-level Isolation Forest detector.

## Technology Stack

| Component | Technology |
|---|---|
| Packet Processing | C++17 |
| Programming | Python |
| Machine Learning | Scikit-learn |
| Explainable AI | SHAP |
| Data Processing | Pandas, NumPy |
| Visualization | Plotly |
| User Interface | Streamlit |
| Build System | CMake, Ninja |
| Testing | Pytest |
| Version Control | Git, GitHub |

## Project Structure

```text
NetSentinel-AI/
├── engine/
│   └── packet_analyzer.cpp
├── pages/
│   ├── 1_Flow_Detection.py
│   ├── 2_Model_Performance.py
│   └── 3_Attack_Explainability.py
├── tests/
├── tools/
│   └── generate_sample_pcap.py
├── dashboard.py
├── ai_engine.py
├── security_alerts.py
├── session_manager.py
├── ui_styles.py
├── data_preprocessing.py
├── train_model.py
├── flow_detector.py
├── model_evaluation.py
├── model_explainability.py
├── shap_explainer.py
├── CMakeLists.txt
├── requirements.txt
└── README.md
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/sids-dev/NetSentinel-AI.git
cd NetSentinel-AI
```

### 2. Install Python dependencies (Windows)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 3. Build the C++ engine

Install a C++17-compatible compiler, CMake and Ninja.

```powershell
cmake -S . -B build -G Ninja
cmake --build build
```

### 4. Generate synthetic network traffic

```powershell
.\.venv\Scripts\python.exe tools/generate_sample_pcap.py
```

### 5. Analyze the sample capture

```powershell
.\build\packet_analyzer.exe samples/sample_traffic.pcap
```

### 6. Train the supervised model

Download the official UNSW-NB15 dataset:

https://research.unsw.edu.au/projects/unsw-nb15-dataset

Place the training and testing CSV files inside the datasets directory.

```powershell
.\.venv\Scripts\python.exe train_model.py
```

### 7. Launch the dashboard

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard.py
```

Open http://localhost:8501 in your browser.

## Dashboard Modules

### Network Analytics

Visualizes packet counts, IP addresses, protocol distribution, destination ports, payload sizes and traffic timelines.

### AI Anomaly Detection

Uses Isolation Forest to identify unusual packet-level patterns without requiring labeled training data.

### Supervised Intrusion Detection

Uses Random Forest to classify compatible network flow records as normal or attack traffic.

### Explainable AI

Uses SHAP to explain how individual features influence model predictions.

### Security Monitoring

Generates suspicious traffic alerts and downloadable CSV reports for further investigation.

## Automated Testing

```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -v
```

The supervised tests require the downloaded dataset and locally trained model artifacts.

## Limitations

- Supports classic Ethernet PCAP files.
- Full IPv6 decoding and PCAPNG are not implemented.
- Currently designed for offline traffic analysis.
- Anomalies do not necessarily represent confirmed attacks.
- Supervised predictions require compatible flow-level features.
- Benchmark performance does not guarantee real-world detection accuracy.

## Future Enhancements

- Real-time network monitoring.
- Full IPv6 and PCAPNG support.
- Deep learning-based intrusion detection.
- Multiclass attack classification.
- Docker-based deployment.
- Real-time security notifications.

## Developer

**Miriyala Sai Siddhartha Reddy**

B.Tech — Computer Science and Engineering (AI & ML)

Interests: Artificial Intelligence, Machine Learning,
Cybersecurity and Software Development.

GitHub: https://github.com/sids-dev

## Acknowledgements

- UNSW Canberra for the UNSW-NB15 dataset.
- Scikit-learn, Streamlit, Plotly and SHAP communities.
- The initial development explored the Packet_analyzer
  repository by perryvegehan:
  https://github.com/perryvegehan/Packet_analyzer

The public edition uses a newly implemented C++ packet
processing engine rather than redistributing the original
repository's engine or Git history.

## Disclaimer

This project is intended for educational, research and
authorized network security analysis purposes.

## License

The independently developed project code is licensed under the MIT License.
See [LICENSE](LICENSE) for details.

Third-party dependencies and datasets retain their respective licenses.
