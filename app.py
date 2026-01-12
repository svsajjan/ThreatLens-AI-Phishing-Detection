import streamlit as st
import pickle
import tldextract
import validators
import re
import matplotlib.pyplot as plt

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "verification", "update", "secure",
    "account", "signin", "banking", "payment", "confirm"
]

TRUSTED_BRANDS = [
    "paypal", "google", "facebook", "amazon", "apple",
    "microsoft", "netflix", "instagram", "linkedin"
]
OFFICIAL_DOMAINS = {
    "google": ["google"],
    "paypal": ["paypal"],
    "amazon": ["amazon"],
    "facebook": ["facebook"],
    "apple": ["apple"],
    "microsoft": ["microsoft", "microsoftonline"],
    "netflix": ["netflix"],
    "instagram": ["instagram"],
    "linkedin": ["linkedin"]
}
IDENTITY_PROVIDER_DOMAINS = {
    "login.microsoftonline.com",
    "account.microsoft.com",
    "accounts.google.com",
    "appleid.apple.com",
    "login.live.com",
    "login.yahoo.com"
}


# PAGE CONFIG ----------------
st.set_page_config(
    page_title="ThreatLens AI | Phishing Detection",
    page_icon="🛡️",
    layout="wide"
)

# Load the pre-trained model
@st.cache_resource
def load_model():
    try:
        with open('model/final_phishing_model.pkl', 'rb') as f:
            model = pickle.load(f)
        return model
    except:
        return None

model = load_model()

# ThreatLens AI Logo (SVG)
LOGO_SVG = '<svg width="40" height="40" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M20 2L8 8V18C8 28 20 36 20 36C20 36 32 28 32 18V8L20 2Z" fill="#0ea5e9" stroke="#22c55e" stroke-width="1.5"/><circle cx="20" cy="18" r="6" fill="none" stroke="#38bdf8" stroke-width="1.5"/><circle cx="20" cy="18" r="3" fill="#38bdf8"/><path d="M15 22L18 25L26 15" stroke="#22c55e" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" fill="none"/></svg>'

# Feature extraction function
def extract_features(url):
    try:
        url = url.strip().lower()
        parsed = tldextract.extract(url)

        having_ip = -1 if re.search(r'\d{1,3}(\.\d{1,3}){3}', url) else 1

        url_len = len(url)
        if url_len < 54:
            url_length = -1
        elif url_len <= 75:
            url_length = 0
        else:
            url_length = 1

        shorteners = ['bit.ly', 'tinyurl', 'ow.ly', 'goo.gl', 't.co']
        shortening = -1 if any(s in url for s in shorteners) else 1

        at_symbol = -1 if '@' in url else 1

        pos = url.find("://")
        double_slash = -1 if pos != -1 and '//' in url[pos + 3:] else 1

        prefix_suffix = -1 if '-' in parsed.domain else 1

        sub_count = len(parsed.subdomain.split('.')) if parsed.subdomain else 0
        if sub_count == 0:
            subdomain = -1
        elif sub_count == 1:
            subdomain = 0
        else:
            subdomain = 1

        ssl = 1 if url.startswith('https://') else -1

        neutral = 0

        return [
            having_ip, url_length, shortening, at_symbol,
            double_slash, prefix_suffix, subdomain, ssl,

            neutral, neutral, neutral, neutral,
            neutral, neutral, neutral, neutral,
            neutral, neutral, neutral, neutral,
            neutral, neutral, neutral, neutral,
            neutral, neutral, neutral, neutral,
            neutral, neutral, neutral
        ]

    except Exception:
        return [0] * 31

def show_reason_pie(url, prediction, confidence):
    # -------------------------------
    # Raw scoring (0–100 scale)
    # -------------------------------

    rule_score = 0
    structure_score = 0
    security_score = 0

    # Rule-based signals
    if "@" in url:
        rule_score += 30
    if any(word in url for word in SUSPICIOUS_KEYWORDS):
        rule_score += 40
    if re.search(r'\d{1,3}(\.\d{1,3}){3}', url):
        rule_score += 30

    rule_score = min(rule_score, 100)

    # URL structure
    if len(url) > 75:
        structure_score += 40
    if "-" in url:
        structure_score += 30
    if url.count('.') > 3:
        structure_score += 30

    structure_score = min(structure_score, 100)

    # Security signals
    if url.startswith("https://"):
        security_score = 90
    else:
        security_score = 30

    # ML confidence already 0–100
    ml_score = confidence

    # -------------------------------
    # Normalize to 100%
    # -------------------------------
    total = rule_score + structure_score + security_score + ml_score

    values = [
        (rule_score / total) * 100,
        (structure_score / total) * 100,
        (ml_score / total) * 100,
        (security_score / total) * 100
    ]

    labels = [
        "Rule-based Checks",
        "URL Structure",
        "ML Prediction",
        "Security Signals"
    ]

    colors = ["#ef4444", "#38bdf8", "#22d3ee", "#22c55e"]

    fig, ax = plt.subplots(figsize=(5.5, 5.5), facecolor="#020617")
    ax.set_facecolor("#020617")

    ax.pie(
        values,
        labels=labels,
        colors=colors,
        autopct="%1.0f%%",
        startangle=140,
        wedgeprops=dict(edgecolor="#020617", linewidth=2),
        textprops=dict(color="#e5e7eb", fontsize=11, weight="bold")
    )

    ax.set_title(
        "Threat Contribution Analysis",
        color="#e5e7eb",
        fontsize=14,
        fontweight="bold"
    )

    st.pyplot(fig)

def explain_prediction(prediction, reasons):
    if prediction == 1:
        st.markdown("### 🚨 Why this URL is considered **PHISHING**")
    else:
        st.markdown("### ✅ Why this URL is considered **SAFE**")

    for r in reasons:
        st.write("•", r)


def predict_url(url):

    if model is None:
        return None, "❌ Model not loaded", 0.0

    url = url.strip().lower()
    parsed = tldextract.extract(url)

    domain = parsed.domain
    suffix = parsed.suffix
    subdomain = parsed.subdomain

    full_domain = f"{domain}.{suffix}"
    full_host = f"{subdomain}.{full_domain}" if subdomain else full_domain

    # -------------------------------------------------
    # RULE 1️⃣ IP-based URLs → PHISHING
    # -------------------------------------------------
    if re.search(r'\d{1,3}(\.\d{1,3}){3}', url):
        return 1, "🚨 PHISHING (IP-based URL)", 100.0

    # -------------------------------------------------
    # RULE 2️⃣ Trusted Identity Providers → SAFE
    # -------------------------------------------------
    if full_host in IDENTITY_PROVIDER_DOMAINS:
        return 0, "✅ SAFE (Trusted Login Provider)", 99.0

    # -------------------------------------------------
    # RULE 3️⃣ Official Brand Domains → SAFE
    # -------------------------------------------------
    OFFICIAL_FULL_DOMAINS = {
        "google.com", "paypal.com", "amazon.com",
        "facebook.com", "apple.com", "microsoft.com",
        "netflix.com", "instagram.com", "linkedin.com"
    }

    if full_domain in OFFICIAL_FULL_DOMAINS:
        return 0, "✅ SAFE (Official Brand Domain)", 99.0

    # -------------------------------------------------
    # RULE 4️⃣ Brand Impersonation Detection
    # -------------------------------------------------
    for brand in TRUSTED_BRANDS:
        if brand in domain:
            if full_domain not in OFFICIAL_FULL_DOMAINS:
                if any(word in url for word in SUSPICIOUS_KEYWORDS):
                    return 1, "🚨 PHISHING (Brand Impersonation)", 95.0

    # -------------------------------------------------
    # RULE 5️⃣ HTTP + Sensitive Keywords → PHISHING
    # -------------------------------------------------
    if url.startswith("http://") and any(word in url for word in SUSPICIOUS_KEYWORDS):
        return 1, "🚨 PHISHING (Insecure HTTP)", 90.0

    # -------------------------------------------------
    # RULE 6️⃣ ML FALLBACK (NO CONFIDENCE BOOSTING)
    # -------------------------------------------------
    features = extract_features(url)

    if len(features) != 31:
        return None, "❌ Feature extraction error", 0.0

    prediction = model.predict([features])[0]
    probs = model.predict_proba([features])[0]

    confidence = round(max(probs) * 100, 2)

    if prediction == 1:
        return 1, "🚨 PHISHING (ML Detected)", confidence
    else:
        return 0, "✅ SAFE (ML Detected)", confidence
# ---------------- GLOBAL STYLES ----------------
st.markdown("""
<style>
html, body, [class*="stApp"] {
    background: linear-gradient(135deg, #020617, #020617);
    font-family: 'Segoe UI', sans-serif;
    color: #e5e7eb;
}

.block-container {
    padding: 2.5rem 4rem;
}

footer, header {
    visibility: hidden;
}

/* HERO */
.hero {
    padding: 80px 70px;
    border-radius: 30px;
    background: radial-gradient(circle at top left, #0ea5e9, #020617 60%);
    border: 1px solid rgba(255,255,255,0.08);
}

.hero-title {
    font-size: 54px;
    font-weight: 900;
    background: linear-gradient(90deg, #38bdf8, #22c55e);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}

.hero-sub {
    font-size: 18px;
    color: #cbd5f5;
    max-width: 720px;
    margin-top: 16px;
}

.badge {
    display: inline-block;
    padding: 6px 16px;
    border-radius: 999px;
    background: rgba(34,197,94,0.15);
    color: #22c55e;
    font-size: 13px;
    margin-bottom: 18px;
}

/* CTA BOX */
.cta-box {
    margin-top: 60px;
    padding: 60px;
    border-radius: 28px;
    background: linear-gradient(135deg, #020617, #0f172a);
    border: 1px solid rgba(34,211,238,0.6);
    box-shadow: 0 0 60px rgba(34,211,238,0.25);
    text-align: center;
}

.cta-title {
    font-size: 40px;
    font-weight: 800;
}

.cta-sub {
    margin-top: 12px;
    font-size: 17px;
    color: #94a3b8;
    max-width: 700px;
    margin-left: auto;
    margin-right: auto;
}

/* CENTER CTA BUTTON */
.center-btn {
    display: flex;
    justify-content: center;
    margin-top: 30px;
}

/* BUTTON STYLE */
div.stButton > button {
    padding: 14px 32px;
    font-size: 16px;
    font-weight: 700;
    border-radius: 14px;
    background: linear-gradient(135deg, #22d3ee, #38bdf8);
    color: #020617;
    border: none;
    cursor: pointer;
    box-shadow: 0 0 30px rgba(34,211,238,0.5);
    transition: all 0.3s ease;
}

div.stButton > button:hover {
    transform: translateY(-2px);
    box-shadow: 0 0 45px rgba(34,211,238,0.8);
}
</style>
""", unsafe_allow_html=True)

# ---------------- SESSION STATE ----------------
if "page" not in st.session_state:
    st.session_state.page = "Home"
if "logged_in" not in st.session_state:
    st.session_state.logged_in = False
if "username" not in st.session_state:
    st.session_state.username = ""
if "free_uses" not in st.session_state:
    st.session_state.free_uses = 0  # Track free detector uses

# ---------------- TOP BAR ----------------
col1, col2, col3, col4 = st.columns([7, 1, 1, 1])

with col1:
    st.markdown(
        f"""
        <div style="display:flex; align-items:center; gap:10px;">
            {LOGO_SVG}
            <span style="font-size:20px; font-weight:bold; background: linear-gradient(90deg, #38bdf8, #22c55e); -webkit-background-clip: text; -webkit-text-fill-color: transparent;">
                ThreatLens AI
            </span>
        </div>
        """,
        unsafe_allow_html=True
    )

if not st.session_state.logged_in:
    with col2:
        if st.button("Login"):
            st.session_state.page = "Login"
            st.rerun()
    with col3:
        if st.button("Sign Up"):
            st.session_state.page = "Sign Up"
            st.rerun()

# ======================================================
# LOGIN PAGE
# ======================================================
if st.session_state.page == "Login":

    st.markdown("<br><br>", unsafe_allow_html=True)
    
    # Login container
    col_left, col_center, col_right = st.columns([1, 2, 1])
    
    with col_center:
        st.markdown(
            "<div style='text-align:center; margin-bottom:30px;'>"
            "<div style='font-size:40px; margin-bottom:10px;'>🔐</div>"
            "<div style='font-size:28px; font-weight:bold; color:#38bdf8;'>Welcome Back</div>"
            "<div style='font-size:14px; color:#cbd5f5; margin-top:8px;'>Sign in to your ThreatLens AI account</div>"
            "</div>",
            unsafe_allow_html=True
        )
        
        st.markdown("<br>", unsafe_allow_html=True)
        
        with st.form("login_form"):
            email = st.text_input(
                "Email or Username",
                placeholder="example@email.com",
                help="Enter your registered email or username"
            )
            password = st.text_input(
                "Password",
                type="password",
                placeholder="Enter your password",
                help="Enter your account password"
            )
            
            # Remember me checkbox
            remember_me = st.checkbox("Remember me", value=False)
            
            st.markdown("<br>", unsafe_allow_html=True)
            
            submit = st.form_submit_button(
                "🔓 Login",
                use_container_width=True
            )

            if submit:
                if not email or not password:
                    st.error("❌ Please enter both email and password")
                else:
                    # TEMP login logic (replace with DB later)
                    st.session_state.logged_in = True
                    st.session_state.username = email.split("@")[0] if "@" in email else email
                    st.session_state.free_uses = 0  # Reset free uses counter on login
                    st.success("✅ Login successful! Welcome back!")
                    st.session_state.page = "Home"
                    st.rerun()
        
        st.markdown("<br>", unsafe_allow_html=True)
        
        # Divider
        st.markdown(
            "<div style='text-align:center; color:#475569;'>─ or ─</div>",
            unsafe_allow_html=True
        )
        
        st.markdown("<br>", unsafe_allow_html=True)
        
        # Additional options
        col1, col2 = st.columns(2)
        
        with col1:
            if st.button("❓ Forgot Password?", use_container_width=True):
                st.info("📧 Password reset link will be sent to your email. (Coming soon)")
        
        with col2:
            if st.button("📝 Create Account", use_container_width=True):
                st.session_state.page = "Sign Up"
                st.rerun()
        
        st.markdown("<br>", unsafe_allow_html=True)
        
        # Back button
        if st.button("← Back to Home", use_container_width=True):
            st.session_state.page = "Home"
            st.rerun()
        
        st.markdown("<br><br>", unsafe_allow_html=True)


# ======================================================
# HOME PAGE
# ======================================================
if st.session_state.page == "Home":

    st.markdown(f"""
    <div class="hero">
        <div style="text-align:center; margin-bottom:20px;">
            {LOGO_SVG}
        </div>
        <div class="badge">🛡️ AI-Powered Cyber Security System</div>
        <div class="hero-title">Phishing Website Detection</div>
        <div class="hero-sub">
            Detect malicious and phishing websites instantly using machine learning
            and domain intelligence.
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="cta-box">
        <div class="cta-title">Stay Protected Against Phishing</div>
        <div class="cta-sub">
            Join thousands of users who trust ThreatLens AI to stay safe online.
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown('<div class="center-btn">', unsafe_allow_html=True)
    # If user is logged in redirect to Detector with prefilled URL
    if st.session_state.logged_in:
        home_url = st.text_input("", placeholder="https://example.com", key="home_scanner", label_visibility="collapsed")
        col_a, col_b, col_c = st.columns([2,1,2])
        with col_b:
            if st.button("🔍 Scan URL"):
                if not home_url:
                    st.error("❌ Please enter a URL to scan")
                else:
                    url_to_check = home_url if home_url.startswith(('http://','https://')) else f'https://{home_url}'
                    if not validators.url(url_to_check):
                        st.error("❌ Please enter a valid URL (e.g., www.google.com or https://example.com)")
                    else:
                        # Set prefill and navigate to Detector page
                        st.session_state.prefill_url = url_to_check
                        st.session_state.page = "Detector"
                        st.rerun()
    else:
        if st.button("🚀 Get Started Free"):
            st.session_state.page = "Detector"
            st.rerun()
    st.markdown('</div>', unsafe_allow_html=True)

    # ================= HOW IT WORKS (FIXED LOCATION) =================
    st.markdown("<br><br>", unsafe_allow_html=True)

    st.markdown(
        "<h1 style='text-align:center;'>How It <span style='color:#22d3ee;'>Works</span></h1>",
        unsafe_allow_html=True
    )

    st.markdown(
        "<p style='text-align:center; color:#94a3b8; font-size:18px;'>"
        "Our advanced detection system analyzes URLs in real-time to protect you from phishing attacks"
        "</p>",
        unsafe_allow_html=True
    )

    st.markdown("<br><br>", unsafe_allow_html=True)

    def how_step(number, icon, title, desc):
        st.markdown(
            f"""
            <div style="text-align:center;">
                <div style="
                    width:84px;height:84px;
                    border-radius:22px;
                    margin:auto;
                    background:#020617;
                    border:1px solid #22d3ee;
                    display:flex;
                    align-items:center;
                    justify-content:center;
                    position:relative;
                ">
                    <div style="
                        position:absolute;
                        top:-10px;right:-10px;
                        width:28px;height:28px;
                        border-radius:50%;
                        background:#22d3ee;
                        color:#020617;
                        font-weight:bold;
                        display:flex;
                        align-items:center;
                        justify-content:center;
                    ">{number}</div>
                    <span style="font-size:34px;color:#22d3ee;">{icon}</span>
                </div>
                <div style="margin-top:16px;font-size:18px;font-weight:700;color:white;">
                    {title}
                </div>
                <div style="margin-top:6px;font-size:14px;color:#94a3b8;">
                    {desc}
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

    c1, c2, c3, c4, c5, c6, c7 = st.columns([2,0.5,2,0.5,2,0.5,2])

    with c1:
        how_step(1, "🔗", "Paste URL", "Enter any suspicious URL you want to analyze")
    with c2:
        st.markdown("<div style='text-align:center;font-size:28px;color:#22d3ee;'>→</div>", unsafe_allow_html=True)
    with c3:
        how_step(2, "🔍", "Deep Analysis", "Our AI scans for phishing patterns and threats")
    with c4:
        st.markdown("<div style='text-align:center;font-size:28px;color:#22d3ee;'>→</div>", unsafe_allow_html=True)
    with c5:
        how_step(3, "🛡️", "Threat Detection", "Advanced algorithms identify malicious indicators")
    with c6:
        st.markdown("<div style='text-align:center;font-size:28px;color:#22d3ee;'>→</div>", unsafe_allow_html=True)
    with c7:
        how_step(4, "📄", "Get Results", "Receive a detailed safety report instantly")

# ======================================================
# SIGN UP PAGE
# ======================================================
if st.session_state.page == "Sign Up":

    st.markdown("<br><br>", unsafe_allow_html=True)
    
    # Signup container
    col_left, col_center, col_right = st.columns([1, 2, 1])
    
    with col_center:
        st.markdown(
            "<div style='text-align:center; margin-bottom:30px;'>"
            "<div style='font-size:40px; margin-bottom:10px;'>🚀</div>"
            "<div style='font-size:28px; font-weight:bold; color:#38bdf8;'>Create Account</div>"
            "<div style='font-size:14px; color:#cbd5f5; margin-top:8px;'>Join ThreatLens AI and protect yourself from phishing</div>"
            "<div style='font-size:12px; color:#22c55e; margin-top:5px;'>🎁 Get 1 month free trial</div>"
            "</div>",
            unsafe_allow_html=True
        )
        
        st.markdown("<br>", unsafe_allow_html=True)

        with st.form("signup_form"):
            full_name = st.text_input(
                "Full Name",
                placeholder="John Doe",
                help="Enter your full name"
            )
            email = st.text_input(
                "Email Address",
                placeholder="example@email.com",
                help="Use a valid email address"
            )
            password = st.text_input(
                "Password",
                type="password",
                placeholder="Create a strong password",
                help="At least 6 characters recommended"
            )
            
            # Password strength indicator
            if password:
                if len(password) < 6:
                    st.warning("⚠️ Password should be at least 6 characters")
                elif len(password) < 10:
                    st.info("✅ Password strength: Medium")
                else:
                    st.success("✅ Password strength: Strong")
            
            confirm = st.text_input(
                "Confirm Password",
                type="password",
                placeholder="Repeat your password",
                help="Must match the password above"
            )
            
            # Terms & conditions
            agree = st.checkbox("I agree to the Terms & Conditions", value=False)
            
            st.markdown("<br>", unsafe_allow_html=True)
            
            submit = st.form_submit_button(
                "📝 Create Account",
                use_container_width=True
            )

            if submit:
                if not full_name or not email or not password:
                    st.error("❌ All fields are required")
                elif password != confirm:
                    st.error("❌ Passwords do not match")
                elif len(password) < 6:
                    st.error("❌ Password must be at least 6 characters")
                elif not agree:
                    st.error("❌ You must agree to the Terms & Conditions")
                else:
                    st.success("✅ Account created successfully! Please login.")
                    st.session_state.page = "Login"
                    st.session_state.free_uses = 0  # Reset on signup
                    st.rerun()
        
        st.markdown("<br>", unsafe_allow_html=True)
        
        # Divider
        st.markdown(
            "<div style='text-align:center; color:#475569;'>─ already have an account? ─</div>",
            unsafe_allow_html=True
        )
        
        st.markdown("<br>", unsafe_allow_html=True)
        
        # Login link
        if st.button("🔐 Sign In Instead", use_container_width=True):
            st.session_state.page = "Login"
            st.rerun()
        
        st.markdown("<br>", unsafe_allow_html=True)
        
        # Back button
        if st.button("← Back to Home", use_container_width=True):
            st.session_state.page = "Home"
            st.rerun()
        
        st.markdown("<br><br>", unsafe_allow_html=True)

# ======================================================
# DETECTOR PAGE
# ======================================================
if st.session_state.page == "Detector":
    
    st.markdown("<h1 style='text-align:center; margin-bottom:10px;'>🔍 URL Safety Detector</h1>", unsafe_allow_html=True)
    st.markdown(
        "<p style='text-align:center; color:#94a3b8; font-size:16px; margin-bottom:40px;'>"
        "Paste a URL below and our AI will instantly check if it's safe or a phishing attempt"
        "</p>",
        unsafe_allow_html=True
    )
    
    # Back button
    col_back, col_main = st.columns([1, 9])
    with col_back:
        if st.button("← Back"):
            st.session_state.page = "Home"
            st.rerun()
    
    # Check if user has exceeded free uses
    if not st.session_state.logged_in and st.session_state.free_uses >= 2:
        st.markdown("<br><br>", unsafe_allow_html=True)
        st.markdown(
            """
            <div style="
                padding: 40px;
                border-radius: 15px;
                background: linear-gradient(135deg, rgba(59,130,246,0.15), rgba(59,130,246,0.05));
                border: 2px solid #3b82f6;
                text-align: center;
                margin: 20px 0;
            ">
                <div style="font-size:32px; margin-bottom:15px;">🔐</div>
                <div style="font-size:24px; font-weight:bold; color:#3b82f6; margin-bottom:15px;">
                    Free Limit Reached
                </div>
                <div style="font-size:16px; color:#cbd5f5; margin-bottom:25px;">
                    You've used your <span style="font-weight:bold;">2 free scans</span>. 
                    <br>Sign in or create an account to continue scanning unlimited URLs!
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )
        
        st.markdown("<br>", unsafe_allow_html=True)
        col1, col2, col3 = st.columns([2, 1, 2])
        
        with col1:
            if st.button("🔑 Login", use_container_width=True):
                st.session_state.page = "Login"
                st.rerun()
        
        with col3:
            if st.button("📝 Sign Up", use_container_width=True):
                st.session_state.page = "Sign Up"
                st.rerun()
    else:
        st.markdown("<br>", unsafe_allow_html=True)
        
        # Show remaining free uses if not logged in
        if not st.session_state.logged_in:
            remaining = 2 - st.session_state.free_uses
            st.info(f"📊 Free scans remaining: **{remaining}/2**")
        
        # URL Input Section
        st.markdown(
            "<p style='font-size:16px; font-weight:600; margin-bottom:10px;'>Enter URL to Check:</p>",
            unsafe_allow_html=True
        )
        
        # Prefill support: use prefill_url if provided and auto-run once
        prefill = st.session_state.get('prefill_url', '')
        url_input = st.text_input(
            "URL",
            value=prefill,
            placeholder="https://example.com",
            label_visibility="collapsed",
            key="detector_url_input"
        )

        # Check button
        col1, col2, col3 = st.columns([2, 1, 2])
        with col2:
            check_button = st.button("🔍 Check URL", use_container_width=True)

        st.markdown("<br>", unsafe_allow_html=True)

        # If there was a prefill, remove it and auto-run once
        auto_run = False
        if prefill:
            st.session_state.pop('prefill_url', None)
            auto_run = True

        # Result Display
        if check_button or auto_run:
            if not url_input:
                st.error("❌ Please enter a URL to check")
            else:
                # Auto-add https:// if no protocol provided
                url_to_check = url_input if url_input.startswith(('http://', 'https://')) else f'https://{url_input}'
                
                if not validators.url(url_to_check):
                    st.error("❌ Please enter a valid URL (e.g., www.google.com or https://example.com)")
                else:
                    # Increment free uses if not logged in
                    if not st.session_state.logged_in:
                        st.session_state.free_uses += 1
                    
                    with st.spinner("🔄 Analyzing URL..."):
                        result = predict_url(url_to_check)
                    
                    if result[0] is None:
                        st.error(f"Error: {result[1]}")
                    else:
                        prediction, status, confidence = result
                        
                        # Create result container with styling
                        if prediction == 0:  # Safe (legitimate)
                            st.markdown(
                                f"""
                                <div style="
                                    padding: 30px;
                                    border-radius: 15px;
                                    background: linear-gradient(135deg, rgba(34,197,94,0.15), rgba(34,197,94,0.05));
                                    border: 2px solid #22c55e;
                                    margin: 20px 0;
                                ">
                                    <div style="font-size:28px; font-weight:bold; color:#22c55e; margin-bottom:10px;">
                                        ✅ {status}
                                    </div>
                                    <div style="font-size:16px; color:#cbd5f5; margin-bottom:15px;">
                                        This website appears to be <span style="color:#22c55e; font-weight:bold;">SAFE</span> to visit.
                                    </div>
                                    <div style="font-size:14px; color:#94a3b8;">
                                        Confidence: <span style="color:#22c55e; font-weight:bold;">{confidence:.1f}%</span>
                                    </div>
                                </div>
                                """,
                                unsafe_allow_html=True
                            )
                        else:  # Phishing (prediction == 1)
                            st.markdown(
                                f"""
                                <div style="
                                    padding: 30px;
                                    border-radius: 15px;
                                    background: linear-gradient(135deg, rgba(239,68,68,0.15), rgba(239,68,68,0.05));
                                    border: 2px solid #ef4444;
                                    margin: 20px 0;
                                ">
                                    <div style="font-size:28px; font-weight:bold; color:#ef4444; margin-bottom:10px;">
                                        {status}
                                    </div>
                                    <div style="font-size:16px; color:#cbd5f5; margin-bottom:15px;">
                                        This website appears to be <span style="color:#ef4444; font-weight:bold;">SUSPICIOUS</span> and may be a phishing attempt.
                                    </div>
                                    <div style="font-size:14px; color:#94a3b8; margin-bottom:10px;">
                                        Confidence: <span style="color:#ef4444; font-weight:bold;">{confidence:.1f}%</span>
                                    </div>
                                    <div style="font-size:13px; color:#fca5a5; margin-top:15px; padding-top:15px; border-top:1px solid #ef4444;">
                                        ⚠️ <strong>Recommendation:</strong> Do not enter any personal information on this website.
                                    </div>
                                </div>
                                """,
                                unsafe_allow_html=True
                            )
                            # 2️⃣ EXPLAINABLE ANALYSIS  ✅ PLACE IT HERE
                            st.markdown("---")
                            st.markdown("## 📊 URL Analysis & Explanation")

                            reasons = []

                            if "@" in url_to_check:
                                reasons.append("The URL contains '@', often used to hide real destinations")

                            if not url_to_check.startswith("https://"):
                                reasons.append("The website does not use HTTPS encryption")

                            if re.search(r'\d{1,3}(\.\d{1,3}){3}', url_to_check):
                                reasons.append("An IP address is used instead of a domain name")

                            if any(word in url_to_check for word in SUSPICIOUS_KEYWORDS):
                                reasons.append("Sensitive keywords like login/verify detected in the URL")

                            if not reasons:
                                reasons.append("No strong phishing indicators were found")

                            show_reason_pie()
                            explain_prediction(prediction, reasons)
                          
                        # Show checked URL
                        st.markdown(
                            f"""
                            <div style="
                                padding: 15px;
                                border-radius: 10px;
                                background: rgba(255,255,255,0.05);
                                border: 1px solid rgba(255,255,255,0.1);
                                margin-top: 20px;
                            ">
                                <div style="font-size:12px; color:#94a3b8; margin-bottom:5px;">Checked URL:</div>
                                <div style="font-size:13px; color:#e5e7eb; word-break:break-all;">
                                    {url_to_check}
                                </div>
                            </div>
                            """,
                            unsafe_allow_html=True
                        )
                        
        
        # Additional information
        st.markdown("<br><br>", unsafe_allow_html=True)
        
        with st.expander("ℹ️ How does our detection work?"):
            st.markdown("""
            Our AI-powered detection system analyzes multiple factors:
            
            - **URL Structure**: Length, domain composition, special characters
            - **Security Protocol**: HTTPS encryption status
            - **Suspicious Patterns**: IP addresses, unusual formatting
            - **Domain Analysis**: Subdomains, character patterns
            
            The model has been trained on thousands of known phishing and legitimate websites
            to provide accurate predictions with high confidence.
            """)
