import streamlit as st
import numpy as np
import pickle
from urllib.parse import urlparse
import requests
import re
from requests.exceptions import SSLError, Timeout
import ipaddress

# ------------------- CSS -------------------
st.markdown("""
<style>
body {
    background-color: #f4f6f9;
    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
}

/* Navbar */
.navbar {
    background-color: #2c3e50;
    padding: 15px 30px;
    border-radius: 0px 0px 10px 10px;
    color: white;
    font-size: 20px;
    font-weight: bold;
}

/* Footer */
.footer {
    background-color: #2c3e50;
    color: white;
    text-align: center;
    padding: 15px;
    position: fixed;
    left: 0;
    bottom: 0;
    width: 100%;
    font-size: 14px;
}

/* Main Title */
.app-title {
    text-align: center;
    font-size: 42px;
    font-weight: bold;
    color: #2c3e50;
    margin-top: 20px;
}

/* Subtitle */
.app-subtitle {
    text-align: center;
    font-size: 18px;
    color: #555;
    margin-bottom: 30px;
}

/* Card Layout */
.card {
    background-color: white;
    padding: 25px;
    border-radius: 12px;
    box-shadow: 0 4px 15px rgba(0,0,0,0.1);
    margin-bottom: 40px;
}

/* Result Badges */
.result-danger {
    background-color: #e74c3c;
    color: white;
    padding: 15px;
    border-radius: 8px;
    text-align: center;
    font-size: 22px;
    font-weight: bold;
}

.result-safe {
    background-color: #2ecc71;
    color: white;
    padding: 15px;
    border-radius: 8px;
    text-align: center;
    font-size: 22px;
    font-weight: bold;
}
</style>
""", unsafe_allow_html=True)

# ------------------- Navbar -------------------
st.markdown("<div class='navbar'>🔐 Phishing URL Detection System</div>", unsafe_allow_html=True)

# ------------------- LOAD MODEL -------------------
with open('mlp_model.pkl', 'rb') as file:
    model = pickle.load(file)

# ------------------- FEATURE EXTRACTION FUNCTIONS -------------------
# Paste all your previous functions here:
# get_domain, having_ip, have_at_sign, get_length, get_depth, redirection,
# http_domain, tiny_url, prefix_suffix, web_traffic, iframe, mouse_over,
# right_click, forwarding, get_http_response, extract_features, predict_phishing

def get_domain(url):  
    domain = urlparse(url).netloc
    if re.match(r"^www.",domain):
        domain = domain.replace("www.","")
    return domain

def having_ip(url):
    try:
        ipaddress.ip_address(url)
        ip = 1
    except:
        ip = 0
    return ip

def have_at_sign(url):
    if "@" in url:
        at = 1
    else:
        at = 0
    return at

def get_length(url):
    if len(url) < 54:
        length = 0
    else:
        length = 1
    return length

def get_depth(url):
    s = urlparse(url).path.split('/')
    depth = 0
    for j in range(len(s)):
        if len(s[j]) != 0:
            depth = depth+1
    return depth

def redirection(url):
    pos = url.rfind('//')
    if pos > 6:
        if pos > 7:
            return 1
        else:
            return 0
    else:
        return 0

def http_domain(url):
    domain = urlparse(url).netloc
    if 'https' in domain:
        return 1
    else:
        return 0

def tiny_url(url):
    shortening_services = r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|" \
                          r"yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|" \
                          r"short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|" \
                          r"doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|db\.tt|" \
                          r"qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|q\.gs|is\.gd|" \
                          r"po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|x\.co|" \
                          r"prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|" \
                          r"tr\.im|link\.zip\.net"
    match=re.search(shortening_services,url)
    if match:
        return 1
    else:
        return 0

def prefix_suffix(url):
    if '-' in urlparse(url).netloc:
        return 1
    else:
        return 0 

def web_traffic(url):
    try:
        querystring = {"domain": url}
        headers = {
            "X-RapidAPI-Key": "cd4733fedbmsh6f2cfc21cf195f2p1d088djsn84e6c824c74e",
            "X-RapidAPI-Host": "similar-web.p.rapidapi.com"
        }
        response = requests.get("https://similar-web.p.rapidapi.com/get-analysis", headers=headers, params=querystring)
        data = response.json()
        rank = data['GlobalRank']['Rank']
        rank = int(rank)
    except (requests.exceptions.RequestException, ValueError, KeyError):
        rank = 1

    if rank < 100000:
        return 1
    else:
        return 0

def iframe(response):
    if response == "":
        return 1
    else:
        if re.findall(r"[<iframe>|<frameBorder>]", response.text):
            return 0
        else:
            return 1

def mouse_over(response): 
    if response == "" :
        return 1
    else:
        if re.findall("<script>.+onmouseover.+</script>", response.text):
            return 1
        else:
            return 0

def right_click(response):
    if response == "":
        return 1
    else:
        if re.findall(r"event.button ?== ?2", response.text):
            return 0
        else:
            return 1

def forwarding(response):
    if response == "":
        return 1
    else:
        if len(response.history) <= 2:
            return 0
        else:
            return 1

def get_http_response(url):
    try:
        response = requests.get(url, timeout=5)
        return response
    except requests.exceptions.RequestException as e:
        st.error(f"Error: {e}")
        return None

def extract_features(url):
    features = []
    
    features.append(having_ip(url))
    features.append(have_at_sign(url))
    features.append(get_length(url))
    features.append(get_depth(url))
    features.append(redirection(url))
    features.append(http_domain(url))
    features.append(tiny_url(url))
    features.append(prefix_suffix(url))
    dns = 0
    dns_age = 0
    dns_end = 0
    features.append(dns)
    features.append(dns_age)
    features.append(dns_end)
    features.append(web_traffic(url))
    response = get_http_response(url)
    if response is not None:
        features.append(iframe(response))
        features.append(mouse_over(response))
        features.append(right_click(response))
        features.append(forwarding(response))
    else:
        features.extend([0,0,0,0])
    return features

def predict_phishing(features):
    new_data = np.array([features])
    prediction = model.predict(new_data)
    return prediction

# ------------------- MAIN APP -------------------
def main():
    st.markdown("<div class='app-title'>Phishing URL Detection</div>", unsafe_allow_html=True)
    st.markdown("<div class='app-subtitle'>AI-powered system to detect malicious phishing URLs</div>", unsafe_allow_html=True)

    st.markdown("<div class='card'>", unsafe_allow_html=True)
    url = st.text_input("🌐 Enter Website URL", placeholder="https://example.com")
    if st.button("🚀 Analyze URL"):
        if url.strip() == "":
            st.warning("Please enter a valid URL")
        else:
            with st.spinner("🔍 Extracting features and analyzing..."):
                features = extract_features(url)
                prediction = predict_phishing(features)

            if prediction[0] == 0:
                st.markdown("<div class='result-danger'>⚠️ PHISHING WEBSITE DETECTED</div>", unsafe_allow_html=True)
            else:
                st.markdown("<div class='result-safe'>✅ LEGITIMATE WEBSITE</div>", unsafe_allow_html=True)
    st.markdown("</div>", unsafe_allow_html=True)

    # Footer
    st.markdown("<div class='footer'>© 2025 Phishing Detection System | Machine Learning + Cybersecurity</div>", unsafe_allow_html=True)

# ------------------- RUN APP -------------------
if __name__ == '__main__':
    main()
