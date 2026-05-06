from sklearn.linear_model import LogisticRegression
import pandas as pd

def rule_based_classify(features):
    score = 0

    if features['url_length'] > 75:
        score += 2
    elif features['url_length'] > 54:
        score += 1

    if features['having_at_symbol']:
        score += 3

    if features['dot_count'] > 3:
        score += 2

    if not features['is_https']:
        score += 2

    score += features['keyword_count'] * 2

    if features['having_hyphen']:
        score += 1

    if features['is_ip']:
        score += 3

    # NEW FEATURES
    if not features.get('ssl_valid', True):
        score += 3

    if not features.get('dns_valid', True):
        score += 3

    if features.get('redirect_count', 0) > 2:
        score += 2

    if features.get('suspicious_tld', False):
        score += 3

    if score >= 8:
        return "Phishing", score
    elif score >= 4:
        return "Suspicious", score
    else:
        return "Legitimate", score


class MLClassifier:
    def __init__(self):
        self.model = LogisticRegression(max_iter=200)
        self.is_trained = False

        self.feature_columns = [
            'url_length', 'having_at_symbol', 'dot_count', 'is_https',
            'keyword_count', 'having_hyphen', 'is_ip',
            'ssl_valid', 'dns_valid', 'redirect_count', 'suspicious_tld'
        ]

    def train(self, df):
        for col in self.feature_columns:
            if col not in df.columns:
                df[col] = 0

        X = df[self.feature_columns]
        y = df['label']

        self.model.fit(X, y)
        self.is_trained = True

    def predict(self, features_dict):
        if not self.is_trained:
            return None, None

        X_test = pd.DataFrame([features_dict])[self.feature_columns]

        pred = self.model.predict(X_test)[0]
        prob = self.model.predict_proba(X_test)[0][1]

        return ("Phishing" if pred == 1 else "Legitimate"), prob


def final_decision(rule_result, ml_result):
    if ml_result is None:
        return rule_result

    if rule_result == "Phishing" or ml_result == "Phishing":
        return "Phishing"

    if rule_result == "Suspicious":
        return "Suspicious"

    return "Legitimate"