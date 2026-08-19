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
* **Libraries:** python-nmap (optional), re, subprocess
* **Concepts:**

  * Phishing detection
  * Email header analysis
  * Anomaly detection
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
* Detects phishing keywords and patterns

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
* Scalable design for future ML integration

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

* Machine learning classifier integration
* URL sandbox execution
* SIEM integration
* Real-time mail server hooking



## 📜 Disclaimer

This project is strictly for **educational and ethical purposes**. It is intended to demonstrate phishing detection techniques and should not be used for malicious activities.
