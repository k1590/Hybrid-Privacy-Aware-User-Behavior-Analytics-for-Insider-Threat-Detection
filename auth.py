import streamlit as st

def login():
    # Custom CSS for login page
    st.markdown("""
    <style>
    /* Hide Streamlit default elements */
    #MainMenu {visibility: hidden !important;}
    footer {visibility: hidden !important;}
    header {visibility: hidden !important;}
    div[data-testid="stToolbar"] {display: none !important;}
    [data-testid="stMainMenu"] {display: none !important;}
    
    /* Background */
    .stApp {
        background: linear-gradient(135deg, #0f172a 0%, #1e293b 50%, #0f172a 100%) !important;
    }
    
    /* Center the login form */
    div[data-testid="stVerticalBlock"] {
        justify-content: center;
        align-items: center;
    }
    
    /* Title styling */
    h1 {
        color: #f8fafc !important;
        text-align: center;
        font-size: 32px !important;
        font-weight: 700 !important;
        margin-bottom: 5px !important;
    }
    
    /* Subtitle */
    .subtitle {
        color: #94a3b8 !important;
        text-align: center;
        font-size: 14px !important;
        margin-bottom: 30px !important;
    }
    
    /* Input styling */
    .stTextInput > div > div > input {
        background: #0f172a !important;
        border: 1px solid #334155 !important;
        border-radius: 10px !important;
        color: #f8fafc !important;
        padding: 12px 15px !important;
    }
    
    .stTextInput > div > div > input:focus {
        border-color: #3b82f6 !important;
        box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.2) !important;
    }
    
    .stTextInput > div > div > input::placeholder {
        color: #64748b !important;
    }
    
    /* Button styling */
    .stButton > button {
        width: 100%;
        background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%) !important;
        border: none !important;
        border-radius: 10px !important;
        padding: 12px !important;
        font-size: 16px !important;
        font-weight: 600 !important;
    }
    
    .stButton > button:hover {
        background: linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%) !important;
    }
    
    /* Button secondary */
    .stCheckbox > label {
        color: #94a3b8 !important;
    }
    
    /* Spacing */
    .spacer {
        margin: 15px 0;
    }
    
    /* Error message */
    div[data-testid="stAlert"] {
        background: rgba(239, 68, 68, 0.1) !important;
        border: 1px solid rgba(239, 68, 68, 0.3) !important;
    }
    
    /* Divider line */
    hr {
        border: none;
        border-top: 1px solid #334155;
        margin: 20px 0;
    }
    
    /* Footer text */
    .footer-text {
        color: #64748b !important;
        font-size: 12px !important;
        text-align: center;
    }
    
    /* Center align columns */
    div[data-testid="column"] {
        text-align: center;
    }
    </style>
    """, unsafe_allow_html=True)
    
    # Title
    st.markdown("<h1>🛡️ SOC Dashboard</h1>", unsafe_allow_html=True)
    st.markdown("<p class='subtitle'>Insider Threat Detection System</p>", unsafe_allow_html=True)
    
    # Create centered columns for form
    col1, col2, col3 = st.columns([1, 2, 1])
    
    with col2:
        st.markdown("<div class='spacer'></div>", unsafe_allow_html=True)
        
        # Username input
        username = st.text_input(
            "Username",
            placeholder="Enter your username",
            key="login_username"
        )
        
        # Password input
        password = st.text_input(
            "Password",
            placeholder="Enter your password",
            type="password",
            key="login_password"
        )
        
        # Remember me
        remember_me = st.checkbox(
            "Remember me",
            key="remember_me"
        )
        
        st.markdown("<div class='spacer'></div>", unsafe_allow_html=True)
        
        # Login button
        if st.button(
            "Sign In",
            type="primary",
            use_container_width=True,
            key="login_btn"
        ):
            # Validate credentials
            if username == "admin" and password == "admin123":
                st.session_state['logged_in'] = True
                st.session_state['login_error'] = None
                st.rerun()
            else:
                st.error("Invalid username or password")
        
        # Forgot password link
        st.markdown("<p style='text-align: center; margin-top: 15px;'><a href='#' style='color: #3b82f6; font-size: 13px;'>Forgot password?</a></p>", unsafe_allow_html=True)
        
        # Divider
        st.markdown("<hr>", unsafe_allow_html=True)
        
        # Footer
        st.markdown("<p class='footer-text'>Protected by SOC Security System v2.0</p>", unsafe_allow_html=True)