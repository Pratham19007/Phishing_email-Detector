from spam_scan import scan_email
from ml_detector import ml_detect
from header_analysis import analyze_headers

email_path = input("Enter email file path: ")

with open(email_path, "r") as f:
    email_text = f.read()

sa_flag, sa_output = scan_email(email_path)
ml_flag = ml_detect(email_text)
header_flags = analyze_headers(email_text)

print("\n===== PHISHING DETECTION REPORT =====")
print("SpamAssassin:", "PHISHING" if sa_flag else "CLEAN")
print("ML Detector:", "PHISHING" if ml_flag else "CLEAN")
print("Header Issues:", header_flags)

if sa_flag or ml_flag or header_flags:
    print("\nFINAL VERDICT: ⚠ PHISHING EMAIL")
else:
    print("\nFINAL VERDICT: ✅ LEGITIMATE EMAIL")

