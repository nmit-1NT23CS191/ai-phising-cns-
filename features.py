import re
from urllib.parse import urlparse
import ipaddress

def extract_features(url):
    """
    Extracts features from a URL for phishing detection.
    Returns a dictionary of features.
    """
    
    # 1. URL Length
    url_length = len(url)
    
    # 2. Presence of '@' symbol
    having_at_symbol = 1 if '@' in url else 0
    
    # 3. Number of dots
    dot_count = url.count('.')
    
    # 4. HTTPS Usage
    is_https = 1 if url.startswith('https') else 0
    
    # 5. Suspicious keywords
    suspicious_words = ['login', 'verify', 'bank', 'secure', 'account', 'update', 'signin', 'wp-content', 'admin']
    keyword_count = sum(1 for word in suspicious_words if word in url.lower())
    
    # 6. Presence of '-' (hyphens often used in fake domains)
    having_hyphen = 1 if '-' in urlparse(url).netloc else 0
    
    # 7. Presence of IP Address in URL
    try:
        domain = urlparse(url).netloc
        # Check if netloc is an IP address
        if ':' in domain: # Handle port numbers
            domain = domain.split(':')[0]
        ipaddress.ip_address(domain)
        is_ip = 1
    except ValueError:
        is_ip = 0

    return {
        'url_length': url_length,
        'having_at_symbol': having_at_symbol,
        'dot_count': dot_count,
        'is_https': is_https,
        'keyword_count': keyword_count,
        'having_hyphen': having_hyphen,
        'is_ip': is_ip
    }

def get_reasons(features):
    """
    Returns a list of reasons why a URL might be suspicious based on features.
    """
    reasons = []
    if features['url_length'] > 75:
        reasons.append("URL length is unusually long (> 75 characters).")
    if features['having_at_symbol']:
        reasons.append("URL contains '@' symbol (often used to obscure the true domain).")
    if features['dot_count'] > 3:
        reasons.append(f"High number of dots ({features['dot_count']}) which may indicate deep subdomains.")
    if not features['is_https']:
        reasons.append("URL does not use secure HTTPS.")
    if features['keyword_count'] > 0:
        reasons.append(f"Contains {features['keyword_count']} suspicious keyword(s) like 'login' or 'bank'.")
    if features['having_hyphen']:
        reasons.append("URL domain contains hyphens (frequently used in phishing domains).")
    if features['is_ip']:
        reasons.append("URL uses an IP address instead of a domain name.")
    
    return reasons
