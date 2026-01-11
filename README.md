# 🛡️ ThreatLens AI – Phishing Website Detection

ThreatLens AI is an AI-powered phishing website detection system that analyzes URLs to identify malicious or phishing websites using a hybrid approach of rule-based heuristics and machine learning.

## 🚀 Features
- Detects phishing and legitimate websites
- Hybrid rule-based + ML detection
- Confidence score with explainable results
- Visual analysis using charts
- Login & signup flow
- Free usage limit simulation
- Modern UI using Streamlit

## 🧠 Technologies Used
- Python
- Streamlit
- Machine Learning (Scikit-learn)
- Matplotlib
- Regex & URL parsing

## ⚙️ How It Works
1. User enters a URL
2. Rule-based checks are applied (IP, HTTPS, impersonation)
3. ML model predicts phishing or safe
4. Confidence score and explanation are displayed

## ▶️ How to Run
```bash
pip install -r requirements.txt
streamlit run app.py
