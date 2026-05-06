# AI-Based Phishing URL Detection System 🛡️

A modern, interactive web application to detect phishing URLs using lexical feature extraction and Machine Learning (Logistic Regression). Built with Python and Streamlit.

## 🚀 Features
- **Real-time Feature Extraction**: Analyzes URL length, '@' symbol, suspicious keywords, HTTPS usage, and more.
- **Rule-Based Classification**: Provides immediate risk scoring based on pre-defined security standards.
- **AI-Powered Analysis**: Uses a Scikit-Learn Logistic Regression model to predict the probability of a URL being a phishing attempt.
- **Interactive Dashboard**: Modern UI with visual progress bars, JSON feature breakdown, and risk flags.
- **Educational Mode**: Integrated "Train Model" feature to demonstrate the machine learning lifecycle.

## 🛠️ Technology Stack
- **Frontend**: Streamlit (Python-based Web Framework)
- **Data Science**: Pandas, NumPy
- **Machine Learning**: Scikit-Learn (Logistic Regression)
- **Feature Extraction**: Regular Expressions, URL Parsing

## 📋 Installation & Usage

1. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Run the Application**:
   ```bash
   streamlit run app.py
   ```

3. **How to use**:
   - Enter a URL in the main input field.
   - Click "Train ML Model" in the sidebar to enable the Machine Learning predictions.
   - Expand the "How it works" section to understand the detection logic.

## 🧪 Sample Test Cases
- **Legitimate**: `https://www.google.com`, `https://www.wikipedia.org`
- **Phishing**: `http://secure-login-bank-verify.xyz`, `http://paypal-verification.info/@verify`

## 📂 Project Structure
- `app.py`: Main Streamlit application and UI logic.
- `features.py`: URL feature extraction functions.
- `classifier.py`: Rule-based and ML classification logic.
- `data_handler.py`: Module for generating and loading synthetic training data.
- `requirements.txt`: List of required Python packages.

---
*Developed for College Project Demonstration*
