from features import extract_features
from classifier import rule_based_classify, MLClassifier
from data_handler import load_data
import pandas as pd

def test_system():
    print("--- Starting Phishing Detection System Verification ---")
    
    urls = [
        "https://www.google.com",
        "http://secure-login-bank-verify.xyz"
    ]
    
    print("\n1. Testing Feature Extraction and Rule-Based Logic:")
    for url in urls:
        features = extract_features(url)
        rb_result, rb_score = rule_based_classify(features)
        print(f"URL: {url}")
        print(f"Features: {features}")
        print(f"Result (Rule-Based): {rb_result} (Score: {rb_score})")
        print("-" * 30)

    print("\n2. Testing ML Model Training and Prediction:")
    df = load_data()
    print(f"Dataset loaded with {len(df)} samples.")
    
    ml = MLClassifier()
    ml.train(df)
    print("ML Model trained.")
    
    for url in urls:
        features = extract_features(url)
        ml_result, ml_prob = ml.predict(features)
        print(f"URL: {url}")
        print(f"Result (ML): {ml_result} (Probability: {ml_prob:.4f})")
        print("-" * 30)

    print("\n--- Verification Complete ---")

if __name__ == "__main__":
    test_system()
