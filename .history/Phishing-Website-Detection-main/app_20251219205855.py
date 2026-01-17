import streamlit as st
import numpy as np
import pickle
from urllib.parse import urlparse
import requests
import re
import ipaddress

# ------------------- Feature Extraction Functions -------------------
def get_domain(url):  
    domain = urlparse(url).netloc
    if re.match(r"^www.", domain):
        domain = domain.replace("www.", "")
    return domain

def having_ip(url):
    try:
        ipaddress.ip_address(url)
        return 1
    except:
        return 0

def have_at_sign(url):
    return 1 if "@" in url else 0

def get_length(url):
    return 1 if len(url) >= 54 else 0

def get_depth(url):
    return sum([1 for part in urlparse(url).path.split('/') if part != ""])

def redirection(url):
    pos = url.rfind('//')
    return 1 if pos > 7 else 0

def http_domain(url):
    return 1 if 'https' in urlparse(url).netloc else 0

def tiny_url(url):
    shortening_services = r"bit\.ly|goo\.gl|shorte\.st|tinyurl|t\.co|ow\.ly|is\.gd|cutt\.us"
    return 1 if re.search(shortening_services, url) else 0

def prefix_suffix(url):
    return 1 if '-' in urlparse(url).netloc else 0

def web_traffic(url):
    try:
        querystring = {"domain": url}
        headers = {
            "X-RapidAPI-Key": "YOUR_RAPIDAPI_KEY",
            "X-RapidAPI-Host": "similar-web.p.rapidapi.com"
        }
        response = requests.get("https://similar-web.p.rapidapi.com/get-analysis", headers=headers, params=querystring)
        data = response.json()
        rank = int(data['GlobalRank']['Rank'])
    except:
        rank = 1
    return 1 if rank < 100000 else 0

def iframe(response):
    if response is None or response == "":
        return 1
    return 0 if re.findall(r"[<iframe>|<frameBorder>]", response.text) else 1

def mouse_over(response):
    if response is None or response == "":
        return 1
    return 1 if re.findall("<script>.+onmouseover.+</script>", response.text) else 0

def right_click(response):
    if response is None or response == "":
        return 1
    return 0 if re.findall(r"event.button ?== ?2", response.text) else 1

def forwarding(response):
    if response is None or response == "":
        return 1
    return 0 if len(response.history) <= 2 else 1

def get_http_response(url):
    try:
        response = requests.get(url, timeout=5)
        return response
    except requests.exceptions.RequestException as e:
        st.error(f"Error: {e}")
        return None

def extract_features(url):
    features = [
        having_ip(url), have_at_sign(url), get_length(url),
        get_depth(url), redirection(url), http_domain(url),
        tiny_url(url), prefix_suffix(url),
        0, 0, 0,  # dns, dns_age, dns_end placeholders
        web_traffic(url)
    ]
    response = get_http_response(url)
    if response is not None:
        features += [iframe(response), mouse_over(response), right_click(response), forwarding(response)]
    else:
        features += [0, 0, 0, 0]
    return features

def predict_phishing(features):
    with open('mlp_model.pkl', 'rb') as file:
        loaded_model = pickle.load(file)
    new_data = np.array([features])
    return loaded_model.predict(new_data)

# ------------------- Streamlit App -------------------
def main():
    # ---- CSS Styling ----
    st.markdown("""
        <style>
        /* Full page background */
        .stApp {
            background-color: #f5f5f5;
            min-height: 100vh;
        }
        /* Navbar */
        .navbar {
            background-color: #FF4B4B;
            padding: 15px 30px;
            color: white;
            font-size: 1.2rem;
            font-weight: bold;
            position: fixed;
            top: 0;
            width: 100%;
            z-index: 999;
            display: flex;
            align-items: center;
        }
        .navbar a {
            color: white;
            margin-right: 20px;
            text-decoration: none;
            font-weight: bold;
        }
        /* App Title & Inputs */
        .title {
            color: #FF4B4B;
            font-size: 3rem;
            font-weight: bold;
            text-align: center;
            margin-top: 100px; /* space for navbar */
        }
        .subtitle {
            color: #333333;
            font-size: 1.2rem;
            text-align: center;
            margin-bottom: 20px;
        }
        .stButton>button {
            background-color: #FF4B4B;
            color: white;
            height: 3em;
            width: 100%;
            border-radius: 10px;
            font-size: 1rem;
            font-weight: bold;
        }
        .stTextInput>div>div>input {
            height: 2.5em;
            border-radius: 10px;
            padding-left: 10px;
            font-size: 1rem;
        }
        .result {
            text-align: center;
            font-size: 1.5rem;
            margin-top: 20px;
        }
        /* Footer */
        .footer {
            background-color: #FF4B4B;
            padding: 15px 30px;
            color: white;
            font-size: 0.9rem;
            text-align: center;
            position: fixed;
            bottom: 0;
            width: 100%;
        }
        </style>
        <div class="navbar">
            <a href="#">Home</a>
            <a href="#">About</a>
            <a href="#">Contact</a>
        </div>
    """, unsafe_allow_html=True)

    # ---- HTML Header ----
    st.markdown('<h1 class="title">🚨 Phishing URL Detector</h1>', unsafe_allow_html=True)
    st.markdown('<p class="subtitle">Enter any URL below to check if it is phishing or safe.</p>', unsafe_allow_html=True)

    url = st.text_input("Enter URL here:")

    if st.button("Check URL"):
        st.write("🔍 Extracting features...")
        features = extract_features(url)

        st.write("⚡ Predicting...")
        prediction = predict_phishing(features)

        if prediction[0] == 0:
            st.markdown('<p class="result" style="color:red;">⚠️ Phishing Alert! This URL is classified as phishing.</p>', unsafe_allow_html=True)
        else:
            st.markdown('<p class="result" style="color:green;">✅ No Phishing Detected. This URL seems safe.</p>', unsafe_allow_html=True)

    # ---- Footer ----
    st.markdown("""
        <div class="footer">
            &copy; 2025 PhishSleuth. All rights reserved.
        </div>
    """, unsafe_allow_html=True)

if __name__ == "__main__":
    main()


