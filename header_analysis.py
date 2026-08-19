import re


def analyze_headers(email_text):
    suspicious = []
    lower_text = email_text.lower()

    if "from:" in lower_text and "reply-to:" in lower_text:
        from_match = re.search(r"from:\s*.*?<([^>]+)>", email_text, re.IGNORECASE)
        reply_match = re.search(r"reply-to:\s*.*?<([^>]+)>", email_text, re.IGNORECASE)

        if from_match and reply_match:
            from_email = from_match.group(1).strip().lower()
            reply_email = reply_match.group(1).strip().lower()
            from_domain = from_email.split("@")[-1] if "@" in from_email else ""
            reply_domain = reply_email.split("@")[-1] if "@" in reply_email else ""

            if from_domain and reply_domain and from_domain != reply_domain:
                suspicious.append("Sender domain does not match Reply-To domain")

    if "received:" not in lower_text and "x-originating-ip:" not in lower_text and "return-path:" not in lower_text:
        # Pasted or sample emails often omit full SMTP headers; do not treat this as phishing on its own.
        return suspicious

    return suspicious
