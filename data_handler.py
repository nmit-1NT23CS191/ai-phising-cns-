import pandas as pd
import random
import os
from features import extract_features

def generate_sample_data(filepath="phishing_dataset.csv"):
    """
    Generates a synthetic dataset of URLs and their features for training.
    """
    legitimate_urls = [
        "https://www.google.com",
        "https://www.github.com",
        "https://www.wikipedia.org",
        "https://www.apple.com",
        "https://www.microsoft.com",
        "https://www.amazon.com",
        "https://www.netflix.com",
        "https://www.stackoverflow.com",
        "https://www.python.org",
        "https://www.streamlit.io",
        "https://www.linkedin.com",
        "https://www.twitter.com",
        "https://www.facebook.com",
        "https://www.reddit.com",
        "https://www.nytimes.com",
        "https://www.bbc.com",
    ]
    
    phishing_urls = [
        "http://secure-login-bank-verify.xyz",
        "http://update-your-account-now.info/login",
        "http://192.168.1.1/secure/signin",
        "http://paypal-verification-center.com/@verify",
        "http://amazon-gift-card-win.top",
        "http://bit.ly/fake-login-342",
        "http://verification-required-bank.net",
        "http://login.secure-bank-update.com",
        "http://official-apple-support-signin.link",
        "http://microsoft-office-update.shop",
        "http://netflix-billing-issue.cc",
        "http://bankofamerica-login-secure.xyz",
        "http://chase-online-verify.info",
        "http://wellsfargo-account-update.top",
        "http://login-gmail-security.biz",
        "http://instagram-verify-badge.online",
    ]
    
    data = []
    
    # Process legitimate URLs
    for url in legitimate_urls:
        features = extract_features(url)
        features['label'] = 0 # 0 for Legitimate
        data.append(features)
        
    # Process phishing URLs
    for url in phishing_urls:
        features = extract_features(url)
        features['label'] = 1 # 1 for Phishing
        data.append(features)
        
    df = pd.DataFrame(data)
    df.to_csv(filepath, index=False)
    return filepath

def load_data(filepath="phishing_dataset.csv"):
    """loads the dataset, generating it if it doesn't exist."""
    if not os.path.exists(filepath):
        generate_sample_data(filepath)
    return pd.read_csv(filepath)
