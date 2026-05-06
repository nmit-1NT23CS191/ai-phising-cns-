import streamlit as st
import validators
import time
import socket
import ssl
import hashlib
import requests
from urllib.parse import urlparse

from features import extract_features, get_reasons
from classifier import rule_based_classify, MLClassifier, final_decision
from data_handler import load_data

st.set_page_config(layout="wide")

# ---------------- SESSION ----------------
if 'ml_model' not in st.session_state:
    st.session_state.ml_model = MLClassifier()
    st.session_state.is_trained = False

# ---------------- FUNCTIONS ----------------
def check_ssl(url):
    try:
        hostname = urlparse(url).hostname
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
            s.settimeout(3)
            s.connect((hostname, 443))
            return True
    except:
        return False

def dns_check(url):
    try:
        socket.gethostbyname(urlparse(url).netloc)
        return True
    except:
        return False

def url_hash(url):
    return hashlib.sha256(url.encode()).hexdigest()

def check_redirects(url):
    try:
        r = requests.get(url, timeout=5)
        return len(r.history), r.url
    except:
        return 0, url

def check_tld(url):
    risky = ['.xyz', '.tk', '.ml', '.ga']
    return any(url.endswith(t) for t in risky)

# ---------------- UI STYLE ----------------
st.markdown("""
<style>
.card {
    background: white;
    padding: 18px;
    border-radius: 12px;
    text-align: center;
    box-shadow: 0 2px 8px rgba(0,0,0,0.08);
    font-weight: 600;
}
.safe { color: green; }
.danger { color: red; }
.warn { color: orange; }
.section-title {
    font-size: 20px;
    font-weight: bold;
    margin-top: 20px;
}
</style>
""", unsafe_allow_html=True)

# ---------------- SIDEBAR ----------------
with st.sidebar:
    st.title("🛡️ PhishShield Pro")

    if st.button("Train ML Model"):
        df = load_data()
        st.session_state.ml_model.train(df)
        st.session_state.is_trained = True
        st.success("Model Trained")

# ---------------- MAIN ----------------
st.title("🔍 AI-Based Phishing URL Detection")

url_input = st.text_input("Enter URL")

if url_input and validators.url(url_input):

    with st.spinner("Analyzing..."):
        time.sleep(1)

        features = extract_features(url_input)

        ssl_valid = check_ssl(url_input)
        dns_valid = dns_check(url_input)
        hash_val = url_hash(url_input)
        redirects, final_url = check_redirects(url_input)
        tld_flag = check_tld(url_input)

        features['ssl_valid'] = ssl_valid
        features['dns_valid'] = dns_valid
        features['redirect_count'] = redirects
        features['suspicious_tld'] = tld_flag

    rb_result, rb_score = rule_based_classify(features)

    ml_result, ml_prob = None, None
    if st.session_state.is_trained:
        ml_result, ml_prob = st.session_state.ml_model.predict(features)

    final = final_decision(rb_result, ml_result)

    # ---------------- RESULT ----------------
    col1, col2 = st.columns(2)

    with col1:
        if final == "Phishing":
            st.error("🔴 HIGH RISK")
        elif final == "Suspicious":
            st.warning("🟡 SUSPICIOUS")
        else:
            st.success("🟢 SAFE")

        st.progress(rb_score / 20)
        st.write(f"Risk Score: {rb_score}/20")

    with col2:
        if ml_result:
            st.write(f"ML Result: {ml_result}")
            st.progress(ml_prob)
            st.write(f"Confidence: {ml_prob*100:.2f}%")

    # ---------------- SECURITY CARDS ----------------
    st.markdown('<div class="section-title">🔐 Security Checks</div>', unsafe_allow_html=True)

    c1, c2, c3, c4 = st.columns(4)

    c1.markdown(f'<div class="card {"safe" if ssl_valid else "danger"}">🔒 SSL Certificate<br><br>{"Valid" if ssl_valid else "Invalid"}</div>', unsafe_allow_html=True)

    c2.markdown(f'<div class="card warn">📅 Domain Age<br><br>Unknown</div>', unsafe_allow_html=True)

    c3.markdown(f'<div class="card {"safe" if dns_valid else "danger"}">🌐 DNS Resolution<br><br>{"Valid" if dns_valid else "Failed"}</div>', unsafe_allow_html=True)

    color = "danger" if redirects > 2 else "safe"
    c4.markdown(f'<div class="card {color}">🔁 Redirects<br><br>{redirects}</div>', unsafe_allow_html=True)

    # ---------------- URL DETAILS ----------------
    st.markdown('<div class="section-title">📊 URL Analysis Details</div>', unsafe_allow_html=True)

    d1, d2, d3, d4 = st.columns(4)
    d1.metric("Length", features['url_length'])
    d2.metric("Dots", features['dot_count'])
    d3.metric("@ Symbol", "Yes" if features['having_at_symbol'] else "No")
    d4.metric("HTTPS", "Yes" if features['is_https'] else "No")

    d5, d6, d7 = st.columns(3)
    d5.metric("Keywords", features['keyword_count'])
    d6.metric("Hyphen", "Yes" if features['having_hyphen'] else "No")
    d7.metric("IP Address", "Yes" if features['is_ip'] else "No")

    # ---------------- HASH ----------------
    st.markdown('<div class="section-title">🔐 SHA-256 Hash</div>', unsafe_allow_html=True)
    st.code(hash_val)

    # ---------------- REASONS ----------------
    st.markdown('<div class="section-title">⚠️ Why this URL is risky?</div>', unsafe_allow_html=True)

    reasons = get_reasons(features)
    if reasons:
        for r in reasons:
            st.error(r)
    else:
        st.success("No major risks detected")

else:
    st.info("Enter valid URL")