# Hybrid Phishing Email Detection System 

## 📌 Overview

This project implements a **hybrid phishing email detection system** designed for cybersecurity internships and entry-level security analyst roles. The system runs on **Kali Linux** and combines **rule-based email analysis using SpamAssassin** with **Python-based automation and machine learning concepts** to detect phishing and insider-style social engineering attacks.

The goal of the project is to simulate how **real-world enterprise email security gateways** analyze emails for malicious intent.

---

## 🎯 Objectives

* Detect phishing emails using industry-standard security tools
* Analyze email content, headers, and URLs
* Reduce false positives using hybrid detection logic
* Gain hands-on experience with Kali Linux cybersecurity tools

---

## 🛠️ Tools & Technologies Used

* **Operating System:** Kali Linux
* **Cybersecurity Tool:** SpamAssassin
* **Programming Language:** Python 3
* **Libraries:** Flask, scikit-learn, python-nmap (optional), re, subprocess
* **Concepts:**

  * Phishing detection
  * Email header analysis
  * Anomaly detection
  * TF-IDF + logistic regression content classifier
  * Rule-based + ML hybrid approach

---

## 🔍 Detection Methodology

### 1️⃣ SpamAssassin-Based Detection

* Scans email content using predefined rules
* Assigns a spam/phishing score
* Flags emails exceeding the security threshold

### 2️⃣ Email Header Analysis

* Checks sender domain mismatches
* Identifies spoofed email headers
* Detects suspicious routing patterns

### 3️⃣ URL & Content Analysis

* Extracts URLs from email body
* Flags shortened or suspicious domains
* Classifies email content with a cached TF-IDF and logistic regression model

The classifier trains at first use from `data/email_dataset.csv`. The dataset
must contain these columns:

```csv
text,label
"Email body or subject text",1
"Normal business email",0
```

Use `1` or `phishing` for malicious messages and `0` or `legitimate` for safe
messages. To use another file, set `PHISHING_DATASET_PATH` before starting the
application. The model returns a phishing label and confidence score through
the `/api/analyze` response. Use a large, representative, reviewed dataset
and evaluate the decision threshold against validation data for production.

### Training with the Kaggle dataset

This project targets the [Phishing Email Detection dataset on Kaggle](https://www.kaggle.com/datasets/subhajournal/phishingemails),
which provides `Phishing_Email.csv` with `Email Text` and `Email Type` columns.
Download that file into `data/`, then run:

```powershell
py -3 -m pip install -r requirements.txt
py -3 train_model.py --dataset data/Phishing_Email.csv
```

The command creates `models/phishing_model.joblib` after printing holdout
precision, recall, F1, and accuracy. The Flask app loads that saved model on
the first analysis request. If no saved model exists, it trains from
`data/email_dataset.csv`.

### 4️⃣ Hybrid Decision Logic

* Combines SpamAssassin score + behavioral indicators
* Classifies email as:

  * ✅ Legitimate
  * 🚨 Phishing Attempt

---

## 🧠 Why Hybrid Detection?

Traditional rule-based systems alone may fail against advanced phishing attacks. By combining **tool-based detection with behavioral analysis**, this system:

* Improves detection accuracy
* Reduces false positives
* Mimics real SOC email filtering workflows

---

## 📊 Performance Highlights

* Accurate detection of phishing patterns
* Reduced false alerts using threshold-based logic
* Cached content model avoids retraining for every request

---

## 🧪 Sample Output

```
[+] SpamAssassin Score: 6.8
[!] Suspicious URL Detected
[!] Header Anomaly Found

Final Verdict: 🚨 PHISHING EMAIL
```

---

## 🧩 MITRE ATT&CK Mapping

| Technique | Description                |
| --------- | -------------------------- |
| T1566     | Phishing                   |
| T1204     | User Execution             |
| T1071     | Application Layer Protocol |

---

## 📁 Project Structure

```
Hybrid-Phishing-Detector/
├── hybrid_detector.py
├── spamassassin_scan.py
├── header_analysis.py
├── requirements.txt
├── README.md
└── screenshots/
```

---

## 🚀 Future Enhancements

* URL sandbox execution
* SIEM integration
* Real-time mail server hooking



## 📜 Disclaimer

This project is strictly for **educational and ethical purposes**. It is intended to demonstrate phishing detection techniques and should not be used for malicious activities.
