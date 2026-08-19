# ml_detector.py
import re

phishing_keywords = [
    "verify your account",
    "click below",
    "password reset",
    "suspended",
    "login immediately",
    "urgent action required",
    "account will be suspended",
    "click the link below",
    "verify immediately",
]


def ml_detect(email_text):
    email_text = email_text.lower()
    score = 0

    for word in phishing_keywords:
        if word in email_text:
            score += 1

    url_count = len(re.findall(r"https?://\S+", email_text))
    if url_count > 0:
        score += 1

    if "urgent" in email_text and ("verify" in email_text or "account" in email_text):
        score += 1

    if "team meeting" in email_text or "best regards" in email_text:
        score -= 2

    return score >= 3
