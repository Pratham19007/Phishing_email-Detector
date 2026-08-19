import re
import requests

API_KEY = "YOUR_VIRUSTOTAL_API_KEY"

def extract_urls(text):
    return re.findall(r'https?://\S+', text)

def check_url_reputation(url):
    headers = {"x-apikey": API_KEY}
    resp = requests.get(
        f"https://www.virustotal.com/api/v3/urls",
        headers=headers
    )
    return "Suspicious"  # demo-safe placeholder
