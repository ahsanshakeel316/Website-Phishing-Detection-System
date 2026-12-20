
import streamlit as st
import pandas as pd
import joblib
import re
import ipaddress

from urllib.parse import urlparse
from collections import Counter
from math import log2

# ------------------------------------------------------------
# PAGE CONFIGURATION
# ------------------------------------------------------------

st.set_page_config(
    page_title="Website Phishing Detection System",
    page_icon="🔐",
    layout="centered"
)

# ------------------------------------------------------------
# LOAD MODEL
# ------------------------------------------------------------

bundle = joblib.load("model.pkl")

model = bundle["model"]
metrics = bundle["metrics"]

# ------------------------------------------------------------
# FEATURE EXTRACTION
# ------------------------------------------------------------

def extract_features(url):

    url = str(url).strip()

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        url
    ):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    domain_parts = hostname.split(".")

    suspicious_words = [
        "login", "verify", "account", "update",
        "secure", "bank", "signin", "password",
        "confirm", "free", "bonus", "paypal"
    ]

    url_lower = url.lower()

    special_chars = ["@", "-", "_", "=", "?", "%", "&"]

    entropy_counter = Counter(url)

    entropy = -sum(
        (count / len(url)) * log2(count / len(url))
        for count in entropy_counter.values()
    ) if url else 0

    try:
        has_port = int(parsed.port is not None)
    except ValueError:
        has_port = 0

    return {
        "url_length": len(url),
        "domain_length": len(hostname),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "at_count": url.count("@"),
        "slash_count": url.count("/"),
        "question_count": url.count("?"),
        "equal_count": url.count("="),
        "digit_count": sum(c.isdigit() for c in url),
        "special_char_count": sum(
            url.count(c) for c in special_chars
        ),
        "https": int(parsed.scheme.lower() == "https"),
        "has_ip": has_ip,
        "subdomain_count": max(0, len(domain_parts) - 2),
        "suspicious_word_count": sum(
            word in url_lower for word in suspicious_words
        ),
        "has_port": has_port,
        "entropy": entropy
    }

# ------------------------------------------------------------
# APPLICATION INTERFACE
# ------------------------------------------------------------

st.title("🔐 Website Phishing Detection System")

st.write(
    "Machine Learning Based Website Security Analysis"
)

st.warning(
    "Educational prototype only. This tool cannot guarantee "
    "that a website is safe."
)

st.info(
    "Enter any website URL below to check its predicted category."
)

url = st.text_input(
    "Enter Website URL",
    placeholder="https://example.com"
)

if st.button("Analyze Website", use_container_width=True):

    if not url.strip():

        st.warning("Please enter a website URL.")

    elif " " in url.strip():

        st.error("Please enter a valid website URL.")

    else:

        try:

            features = extract_features(url)

            input_data = pd.DataFrame(
                [features],
                columns=bundle["feature_names"]
            )

            prediction = model.predict(input_data)[0]

            probabilities = model.predict_proba(input_data)[0]

            confidence = max(probabilities) * 100

            st.subheader("Analysis Result")

            # Dataset label: 0 = Phishing, 1 = Legitimate

            if prediction == 0:

                st.error("⚠️ Phishing Website Detected!")

                st.write(
                    "The model predicts this URL as potentially malicious."
                )

            else:

                st.success("✅ Legitimate Website Predicted")

                st.write(
                    "The model predicts this URL as legitimate."
                )

            st.metric(
                "Model Confidence",
                f"{confidence:.2f}%"
            )

            st.caption(
                "This is a machine learning prediction, "
                "not a guarantee that a website is safe."
            )

            with st.expander("Model Performance"):

                st.write(
                    f"Accuracy: {metrics['accuracy'] * 100:.2f}%"
                )

                st.write(
                    f"Phishing Precision: {metrics['precision'] * 100:.2f}%"
                )

                st.write(
                    f"Phishing Recall: {metrics['recall'] * 100:.2f}%"
                )

                st.write(
                    f"Phishing F1 Score: {metrics['f1_score'] * 100:.2f}%"
                )

        except Exception as e:

            st.error(f"Analysis Error: {e}")

st.divider()

st.caption(
    "Website Phishing Detection System | Machine Learning Project"
)
