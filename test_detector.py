import unittest

from header_analysis import analyze_headers
from ml_detector import ml_analyze, ml_detect


class DetectorTests(unittest.TestCase):
    def test_legitimate_email_is_not_flagged(self):
        email = """From: HR Department <hr@company.com>
To: employee@company.com
Subject: Team Meeting Reminder
Date: Wed, 6 Mar 2024 09:00:00 +0530
Message-ID: <67890@company.com>

Hello Team,

This is a reminder for the scheduled team meeting tomorrow at 11 AM.

Best Regards,
HR Team
"""
        self.assertFalse(ml_detect(email))
        self.assertEqual(analyze_headers(email), [])

    def test_phishing_email_is_flagged(self):
        email = """From: PayPal Support <support@paypa1.com>
To: victim@gmail.com
Subject: Urgent – Verify Your Account
Date: Tue, 5 Mar 2024 10:15:00 +0530
Message-ID: <12345@paypa1.com>

Dear Customer,

We detected unusual activity on your account.
Your account will be suspended unless you verify immediately.

Click the link below to secure your account:
http://paypa1-secure-login.com

Failure to act within 24 hours will result in permanent suspension.

Regards,
PayPal Security Team
"""
        self.assertTrue(ml_detect(email))

    def test_content_model_returns_confidence_for_phishing_content(self):
        email = """Your mailbox has been locked after suspicious activity.
        Confirm your identity and password within 24 hours to restore access.
        """
        result = ml_analyze(email)

        self.assertTrue(result["flag"])
        self.assertEqual(result["label"], "phishing")
        self.assertGreaterEqual(result["confidence"], 0.5)

    def test_legitimate_security_notice_is_not_flagged(self):
        email = """Subject: Scheduled IT maintenance

        Our IT team will verify your account during the scheduled maintenance.
        Do not share your password. Contact the help desk if you need assistance.
        """
        result = ml_analyze(email)

        self.assertFalse(result["flag"])
        self.assertEqual(result["label"], "legitimate")


if __name__ == "__main__":
    unittest.main()
