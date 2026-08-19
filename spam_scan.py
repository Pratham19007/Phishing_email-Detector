import shutil
import subprocess


def scan_email(email_path):
    spamassassin_path = shutil.which("spamassassin")
    if not spamassassin_path:
        return False, "SpamAssassin is not installed or not available on this system."

    result = subprocess.run(
        [spamassassin_path, email_path],
        capture_output=True,
        text=True,
        check=False,
    )
    output = (result.stdout or "") + (result.stderr or "")
    phishing = "SPAM" in output.upper()
    return phishing, output.strip() or "No SpamAssassin output generated."
