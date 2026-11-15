import hmac
import os

import streamlit as st


def _credential(key, env_name):
    """Read an auth credential from Streamlit secrets or the environment."""
    try:
        value = st.secrets.get("auth", {}).get(key)
    except Exception:
        value = None
    if value:
        return str(value)
    return os.environ.get(env_name)


_LOGIN_CSS = """
<style>
#MainMenu, footer, header[data-testid="stHeader"],
[data-testid="stToolbar"], [data-testid="stDecoration"],
[data-testid="stStatusWidget"], [data-testid="stSidebar"],
[data-testid="stSidebarCollapsedControl"], [data-testid="collapsedControl"] {
    display: none !important;
    visibility: hidden !important;
}

.stApp {
    --cyber-cyan: #42e8f7;
    --cyber-cyan-soft: #9df7ff;
    --cyber-teal: #13b8c8;
    --cyber-text: #eaffff;
    --cyber-muted: #7fa3b4;
    --cyber-dim: #527888;
    --cyber-line: rgba(74, 224, 242, 0.24);
    background: #030a12 !important;
    color: var(--cyber-text);
    font-family: "Segoe UI", "Inter", system-ui, -apple-system, sans-serif;
    isolation: isolate;
}

html, body {
    background: #030a12 !important;
    overflow-x: hidden;
}

[data-testid="stAppViewContainer"],
[data-testid="stMain"],
[data-testid="stMainBlockContainer"],
.block-container {
    background: transparent !important;
}

[data-testid="stMain"] {
    isolation: isolate;
}

[data-testid="stMainBlockContainer"],
.block-container {
    box-sizing: border-box !important;
    width: 100% !important;
    max-width: 1640px !important;
    min-height: 100vh !important;
    margin: 0 auto !important;
    padding-left: clamp(24px, 5vw, 96px) !important;
    padding-right: clamp(24px, 5vw, 96px) !important;
    padding-top: clamp(96px, 11vh, 124px) !important;
    padding-bottom: clamp(80px, 9vh, 104px) !important;
    display: flex !important;
    flex-direction: column !important;
    justify-content: center !important;
}

.st-key-login_panel {
    position: relative;
    width: 100%;
    max-width: 438px;
    margin: 0 auto;
    padding: clamp(26px, 2.7vw, 38px) clamp(24px, 2.7vw, 36px) clamp(22px, 2.3vw, 30px);
    background:
        radial-gradient(120% 90% at 0% 0%, rgba(37, 191, 214, 0.10) 0%, transparent 48%),
        linear-gradient(155deg, rgba(7, 25, 35, 0.91) 0%, rgba(4, 16, 24, 0.86) 52%, rgba(2, 11, 18, 0.94) 100%);
    border: 1px solid rgba(76, 223, 242, 0.28);
    border-radius: 3px;
    box-shadow:
        0 34px 90px rgba(0, 0, 0, 0.58),
        0 0 56px rgba(26, 205, 228, 0.07),
        inset 0 1px 0 rgba(171, 246, 255, 0.07);
    backdrop-filter: blur(17px) saturate(118%);
    -webkit-backdrop-filter: blur(17px) saturate(118%);
    gap: 0.48rem !important;
    animation: panelReveal 0.8s cubic-bezier(0.22, 0.8, 0.32, 1) both;
}

.st-key-login_panel::before {
    content: "";
    position: absolute;
    inset: -1px;
    pointer-events: none;
    background:
        linear-gradient(90deg, var(--cyber-cyan), transparent) left top / 38px 1px no-repeat,
        linear-gradient(180deg, var(--cyber-cyan), transparent) left top / 1px 38px no-repeat,
        linear-gradient(270deg, var(--cyber-cyan), transparent) right top / 38px 1px no-repeat,
        linear-gradient(180deg, var(--cyber-cyan), transparent) right top / 1px 38px no-repeat,
        linear-gradient(90deg, transparent, var(--cyber-cyan)) left bottom / 38px 1px no-repeat,
        linear-gradient(0deg, var(--cyber-cyan), transparent) left bottom / 1px 38px no-repeat,
        linear-gradient(270deg, transparent, var(--cyber-cyan)) right bottom / 38px 1px no-repeat,
        linear-gradient(0deg, var(--cyber-cyan), transparent) right bottom / 1px 38px no-repeat;
    opacity: 0.8;
}

.st-key-login_panel::after {
    content: "";
    position: absolute;
    top: -1px;
    left: 16%;
    right: 16%;
    height: 1px;
    background: linear-gradient(90deg, transparent, var(--cyber-cyan-soft), transparent);
    box-shadow: 0 0 14px rgba(86, 236, 255, 0.6);
    opacity: 0.75;
    pointer-events: none;
}

.login-heading {
    margin: 0 0 0.9rem;
}

.login-heading-rule {
    display: flex;
    align-items: center;
    gap: 7px;
    height: 12px;
    margin-bottom: 16px;
}

.login-heading-rule::before {
    content: "";
    width: 42px;
    height: 2px;
    background: linear-gradient(90deg, var(--cyber-cyan), rgba(66, 232, 247, 0));
    box-shadow: 0 0 12px rgba(66, 232, 247, 0.55);
}

.login-heading-rule i {
    display: block;
    width: 3px;
    height: 3px;
    border-radius: 50%;
    background: rgba(99, 231, 248, 0.35);
}

.login-heading-rule i:first-of-type {
    background: var(--cyber-cyan-soft);
    box-shadow: 0 0 8px rgba(157, 247, 255, 0.8);
}

.login-title {
    margin: 0 0 7px !important;
    padding: 0 !important;
    color: #f1fdff !important;
    font-family: "Segoe UI", "Inter", system-ui, sans-serif !important;
    font-size: clamp(29px, 2.4vw, 37px) !important;
    font-weight: 300 !important;
    line-height: 1.08 !important;
    letter-spacing: 0.005em !important;
    text-align: left !important;
}

.login-title span {
    color: var(--cyber-cyan);
    text-shadow: 0 0 24px rgba(66, 232, 247, 0.28);
}

.login-subtitle {
    margin: 0 !important;
    color: var(--cyber-muted) !important;
    font-size: 12.5px !important;
    font-weight: 400 !important;
    letter-spacing: 0.045em !important;
    line-height: 1.55 !important;
}

.st-key-login_panel [data-testid="stTextInput"] {
    margin-top: 0.15rem;
}

.st-key-login_panel [data-testid="stTextInput"] label,
.st-key-login_panel [data-testid="stTextInput"] [data-testid="stWidgetLabel"] p {
    color: #8cb9c8 !important;
    font-size: 9.5px !important;
    font-weight: 650 !important;
    letter-spacing: 0.2em !important;
    line-height: 1.4 !important;
    text-transform: uppercase !important;
}

.st-key-login_panel [data-testid="stTextInput"] [data-testid="stWidgetLabel"] {
    margin-bottom: 0.22rem;
}

.st-key-login_panel [data-baseweb="input"],
.st-key-login_panel [data-testid="stTextInputRootElement"] {
    background: rgba(2, 13, 20, 0.78) !important;
    border: 1px solid rgba(80, 205, 223, 0.20) !important;
    border-radius: 2px !important;
    min-height: 48px !important;
    box-shadow: inset 0 0 20px rgba(0, 0, 0, 0.42) !important;
    transition: border-color 180ms ease, box-shadow 180ms ease, background 180ms ease !important;
}

.st-key-login_panel [data-baseweb="input"]:focus-within,
.st-key-login_panel [data-testid="stTextInputRootElement"]:focus-within {
    background: rgba(4, 22, 31, 0.94) !important;
    border-color: rgba(80, 234, 250, 0.74) !important;
    box-shadow:
        0 0 0 1px rgba(80, 234, 250, 0.12),
        0 0 24px rgba(34, 208, 232, 0.15),
        inset 0 0 20px rgba(0, 0, 0, 0.38) !important;
}

.st-key-login_panel [data-baseweb="input"] input,
.st-key-login_panel [data-testid="stTextInputRootElement"] input {
    background: transparent !important;
    color: var(--cyber-text) !important;
    -webkit-text-fill-color: var(--cyber-text) !important;
    font-size: 13.5px !important;
    letter-spacing: 0.02em !important;
    caret-color: var(--cyber-cyan) !important;
}

.st-key-login_panel [data-baseweb="input"] input::placeholder,
.st-key-login_panel [data-testid="stTextInputRootElement"] input::placeholder {
    color: #4f7889 !important;
    opacity: 1 !important;
}

.st-key-login_panel [data-testid="stTextInputIcon"] {
    color: #4fd5e8 !important;
}

.st-key-login_panel [data-testid="stTextInputRootElement"] button {
    background: transparent !important;
    color: #6acad9 !important;
    border: none !important;
}

.st-key-login_panel [data-testid="stTextInputRootElement"] button:hover {
    color: #b7f9ff !important;
}

.st-key-login_panel [data-testid="stCheckbox"] {
    margin-top: 0.1rem;
}

.st-key-login_panel [data-testid="stCheckbox"] label {
    color: #93b8c6 !important;
}

.st-key-login_panel [data-testid="stCheckbox"] [data-testid="stWidgetLabel"] p {
    color: #93b8c6 !important;
    font-size: 11.5px !important;
    letter-spacing: 0.025em !important;
}

.st-key-login_panel [data-testid="stCheckbox"] label > div:first-child {
    background-color: rgba(2, 14, 21, 0.7) !important;
    border-color: rgba(90, 213, 231, 0.35) !important;
    border-radius: 2px !important;
    transition: background-color 160ms ease, border-color 160ms ease, box-shadow 160ms ease !important;
}

.st-key-login_panel [data-testid="stCheckbox"] label > div:first-child:has(svg) {
    background-color: var(--cyber-cyan) !important;
    border-color: var(--cyber-cyan) !important;
    box-shadow: 0 0 14px rgba(66, 232, 247, 0.35) !important;
}

.st-key-login_panel [data-testid="stCheckbox"] label > div:first-child svg {
    color: #031018 !important;
    stroke: #031018 !important;
}

.forgot-wrap {
    display: flex;
    justify-content: flex-end;
}

.forgot {
    width: 100%;
    color: var(--cyber-cyan);
    font-size: 11.5px;
    letter-spacing: 0.02em;
    line-height: 1.4;
    text-align: right;
}

.forgot summary {
    list-style: none;
    cursor: pointer;
    color: #63dfef;
    transition: color 160ms ease, text-shadow 160ms ease;
}

.forgot summary::-webkit-details-marker {
    display: none;
}

.forgot summary::after {
    content: "+";
    display: inline-block;
    margin-left: 5px;
    color: rgba(120, 226, 240, 0.55);
}

.forgot[open] summary::after {
    content: "-";
}

.forgot summary:hover {
    color: #b6f9ff;
    text-shadow: 0 0 12px rgba(89, 230, 247, 0.4);
}

.forgot summary:focus-visible {
    outline: 1px solid rgba(89, 230, 247, 0.6);
    outline-offset: 3px;
}

.forgot-note {
    width: auto;
    margin-top: 9px;
    padding: 10px 12px;
    border: 1px solid rgba(72, 214, 233, 0.26);
    border-radius: 2px;
    background: rgba(3, 15, 23, 0.97);
    box-shadow: 0 14px 36px rgba(0, 0, 0, 0.5), 0 0 20px rgba(28, 198, 220, 0.08);
    color: #86aeba;
    font-size: 10.5px;
    line-height: 1.55;
    text-align: left;
    letter-spacing: 0.025em;
    text-align: left;
}

.st-key-login_panel [data-testid="stButton"] {
    margin-top: 0.45rem;
}

.st-key-login_panel:has(.forgot[open]) [data-testid="stButton"] {
    margin-top: 1rem !important;
}

.st-key-login_panel [data-testid="stButton"] button {
    width: 100% !important;
    min-height: 50px !important;
    padding: 0.7rem 1rem !important;
    border: 1px solid rgba(160, 247, 255, 0.58) !important;
    border-radius: 2px !important;
    background: linear-gradient(100deg, #0faebf 0%, #2fe2f1 48%, #10b8c9 100%) !important;
    color: #021318 !important;
    font-size: 11.5px !important;
    font-weight: 800 !important;
    letter-spacing: 0.24em !important;
    text-transform: uppercase !important;
    box-shadow:
        0 0 26px rgba(40, 216, 237, 0.23),
        0 10px 28px rgba(0, 0, 0, 0.28),
        inset 0 1px 0 rgba(255, 255, 255, 0.42) !important;
    transition: transform 170ms ease, box-shadow 170ms ease, filter 170ms ease !important;
}

.st-key-login_panel [data-testid="stButton"] button:hover {
    transform: translateY(-1px) !important;
    filter: brightness(1.06) !important;
    border-color: rgba(203, 252, 255, 0.85) !important;
    box-shadow:
        0 0 36px rgba(55, 232, 251, 0.36),
        0 14px 34px rgba(0, 0, 0, 0.32),
        inset 0 1px 0 rgba(255, 255, 255, 0.5) !important;
}

.st-key-login_panel [data-testid="stButton"] button:focus-visible {
    outline: 2px solid rgba(125, 243, 255, 0.8) !important;
    outline-offset: 3px !important;
}

.st-key-login_panel [data-testid="stButton"] button:active {
    transform: translateY(0) !important;
    filter: brightness(0.97) !important;
}

.st-key-login_panel [data-testid="stButton"] button p {
    color: #021318 !important;
    font-size: 11.5px !important;
    font-weight: 800 !important;
    letter-spacing: 0.24em !important;
}

.st-key-login_panel [data-testid="stAlert"] {
    margin-top: 0.55rem;
    border: 1px solid rgba(255, 105, 125, 0.3) !important;
    border-radius: 2px !important;
    background: transparent !important;
    box-shadow: 0 0 20px rgba(255, 74, 103, 0.05);
}

.st-key-login_panel [data-testid="stAlertContainer"] {
    border-radius: 2px !important;
    background: linear-gradient(120deg, rgba(94, 17, 32, 0.46), rgba(35, 8, 16, 0.55)) !important;
    box-shadow: inset 0 0 26px rgba(255, 74, 94, 0.05) !important;
    padding: 9px 11px !important;
}

.st-key-login_panel [data-testid="stAlert"] svg {
    color: #ff93a2 !important;
}

.st-key-login_panel [data-testid="stAlert"] p,
.st-key-login_panel [data-testid="stAlert"] div {
    color: #ffb6c3 !important;
    font-size: 11.5px !important;
    letter-spacing: 0.02em !important;
}

.security-strip {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 7px;
    margin-top: 0.65rem;
    padding-top: 0.75rem;
    border-top: 1px solid rgba(74, 224, 242, 0.1);
    color: #608694;
    font-size: 9.5px;
    font-weight: 500;
    letter-spacing: 0.11em;
    text-transform: uppercase;
}

.security-strip svg {
    width: 12px;
    height: 12px;
    flex: 0 0 12px;
    color: #3fc8db;
    opacity: 0.85;
}

.security-strip .security-sep {
    margin: 0 2px;
    color: rgba(66, 232, 247, 0.4);
}

.login-nav {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    z-index: 50;
    height: 84px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 24px;
    padding: 0 clamp(24px, 5vw, 96px);
    background: linear-gradient(180deg, rgba(3, 11, 18, 0.88) 0%, rgba(3, 11, 18, 0.42) 72%, transparent 100%);
    border-bottom: 1px solid rgba(66, 220, 238, 0.09);
    backdrop-filter: blur(10px);
    -webkit-backdrop-filter: blur(10px);
}

.login-nav::after {
    content: "";
    position: absolute;
    left: clamp(24px, 5vw, 96px);
    right: clamp(24px, 5vw, 96px);
    bottom: -1px;
    height: 1px;
    background: linear-gradient(90deg, transparent, rgba(66, 232, 247, 0.24) 20%, rgba(66, 232, 247, 0.05) 55%, transparent);
    pointer-events: none;
}

.login-brand {
    display: flex;
    align-items: center;
    gap: 13px;
    min-width: 0;
}

.brand-mark {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 42px;
    height: 42px;
    flex: 0 0 42px;
    filter: drop-shadow(0 0 10px rgba(59, 228, 246, 0.18));
}

.brand-mark svg {
    width: 42px;
    height: 42px;
}

.brand-copy {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
}

.brand-title {
    color: #ecfdff;
    font-size: 17px;
    font-weight: 350;
    line-height: 1;
    letter-spacing: 0.19em;
    white-space: nowrap;
}

.brand-title b {
    color: var(--cyber-cyan);
    font-weight: 650;
    text-shadow: 0 0 18px rgba(66, 232, 247, 0.32);
}

.brand-subtitle {
    color: #5e8797;
    font-family: "Consolas", "SFMono-Regular", monospace;
    font-size: 8px;
    font-weight: 500;
    line-height: 1;
    letter-spacing: 0.3em;
    white-space: nowrap;
}

.login-nav-links {
    display: flex;
    align-items: center;
    gap: clamp(22px, 2.6vw, 42px);
    color: #7797a5;
    font-size: 12px;
    font-weight: 400;
    letter-spacing: 0.055em;
}

.nav-link {
    position: relative;
    padding: 6px 0;
    cursor: default;
    transition: color 180ms ease;
}

.nav-link:hover {
    color: #bff8ff;
}

.nav-link.current {
    color: #d7fbff;
}

.nav-link.current::after {
    content: "";
    position: absolute;
    left: 0;
    right: 0;
    bottom: -1px;
    height: 1px;
    background: linear-gradient(90deg, transparent, var(--cyber-cyan), transparent);
    box-shadow: 0 0 9px rgba(66, 232, 247, 0.55);
}

.cyber-bg {
    position: fixed;
    inset: 0;
    z-index: -1;
    overflow: hidden;
    pointer-events: none;
    background:
        radial-gradient(circle at 78% 42%, rgba(17, 163, 193, 0.17) 0%, rgba(7, 73, 90, 0.07) 27%, transparent 54%),
        radial-gradient(circle at 11% 76%, rgba(10, 92, 106, 0.11) 0%, transparent 44%),
        radial-gradient(ellipse at 50% 45%, #061923 0%, #030d15 48%, #02080e 100%);
}

.bg-grid {
    position: absolute;
    inset: 0;
    background-image:
        linear-gradient(rgba(57, 189, 212, 0.035) 1px, transparent 1px),
        linear-gradient(90deg, rgba(57, 189, 212, 0.035) 1px, transparent 1px);
    background-size: 88px 88px;
    mask-image: radial-gradient(ellipse at 67% 44%, #000 0%, transparent 68%);
    -webkit-mask-image: radial-gradient(ellipse at 67% 44%, #000 0%, transparent 68%);
    opacity: 0.75;
}

.bg-orbit {
    position: absolute;
    border: 1px solid rgba(60, 208, 229, 0.055);
    border-radius: 50%;
}

.bg-orbit-a {
    width: 72vw;
    height: 72vw;
    right: -26vw;
    top: -18vw;
}

.bg-orbit-b {
    width: 112vh;
    height: 112vh;
    right: -46vh;
    bottom: -62vh;
    border-color: rgba(60, 208, 229, 0.035);
}

.bg-line {
    position: absolute;
    height: 1px;
    background: linear-gradient(90deg, transparent, rgba(66, 232, 247, 0.13), transparent);
    transform-origin: left center;
}

.bg-line-a {
    width: 42vw;
    left: 2vw;
    top: 31%;
    transform: rotate(-19deg);
}

.bg-line-b {
    width: 54vw;
    right: -14vw;
    top: 72%;
    transform: rotate(17deg);
    opacity: 0.55;
}

.bg-line-c {
    width: 28vw;
    left: 31vw;
    top: 13%;
    transform: rotate(63deg);
    opacity: 0.35;
}

.cyber-particles {
    position: absolute;
    inset: 0;
}

.cyber-particles i {
    position: absolute;
    display: block;
    width: 2px;
    height: 2px;
    border-radius: 50%;
    background: #69e8f7;
    box-shadow: 0 0 7px rgba(105, 232, 247, 0.72);
    opacity: var(--o, 0.4);
    animation: particleFloat var(--dur, 12s) ease-in-out infinite;
    animation-delay: var(--delay, 0s);
}

.cyber-floor {
    position: absolute;
    left: -32%;
    right: -32%;
    bottom: -29vh;
    height: 70vh;
    transform: perspective(680px) rotateX(64deg);
    transform-origin: 50% 100%;
    background-image:
        linear-gradient(rgba(58, 215, 236, 0.15) 1px, transparent 1px),
        linear-gradient(90deg, rgba(58, 215, 236, 0.15) 1px, transparent 1px);
    background-size: 62px 62px;
    opacity: 0.36;
    mask-image: linear-gradient(to top, rgba(0, 0, 0, 0.95) 0%, transparent 82%);
    -webkit-mask-image: linear-gradient(to top, rgba(0, 0, 0, 0.95) 0%, transparent 82%);
}

.cyber-horizon {
    position: absolute;
    left: 6%;
    right: 6%;
    bottom: 15vh;
    height: 1px;
    background: linear-gradient(90deg, transparent, rgba(66, 232, 247, 0.28) 38%, rgba(66, 232, 247, 0.42) 50%, rgba(66, 232, 247, 0.28) 62%, transparent);
    box-shadow: 0 0 32px rgba(47, 218, 240, 0.16);
    opacity: 0.8;
}

.cyber-vignette {
    position: absolute;
    inset: 0;
    background:
        radial-gradient(ellipse at 64% 42%, transparent 0%, transparent 38%, rgba(1, 7, 12, 0.34) 74%, rgba(1, 6, 10, 0.58) 100%),
        linear-gradient(180deg, rgba(2, 8, 13, 0.18) 0%, transparent 22%, transparent 74%, rgba(1, 6, 10, 0.4) 100%);
}

.globe-stage, .st-key-globe_visual {
    position: relative;
    width: min(100%, 720px, 76vh);
    margin: 0 auto;
    animation: globeFloat 16s ease-in-out infinite, globeReveal 1.1s ease-out both;
}

.st-key-globe_visual {
    width: min(100%, 650px, 69vh);
    margin: 0 auto;
    animation: globeReveal 1.1s ease-out both;
}

.st-key-globe_visual [data-testid="stImage"] {
    width: 100%;
}

.st-key-globe_visual img {
    display: block;
    width: 100% !important;
    height: auto !important;
    animation: globeFloat 16s ease-in-out infinite;
    filter: drop-shadow(0 0 38px rgba(44, 220, 243, 0.12));
}

.globe-halo {
    position: absolute;
    inset: 4%;
    border-radius: 50%;
    background: radial-gradient(circle, rgba(56, 228, 249, 0.17) 0%, rgba(17, 120, 145, 0.09) 42%, transparent 69%);
    filter: blur(18px);
    animation: haloPulse 9s ease-in-out infinite;
    pointer-events: none;
}

.globe-svg {
    position: relative;
    display: block;
    width: 100%;
    height: auto;
    overflow: visible;
}

.globe-grid-line {
    fill: none;
    stroke: #b9f7ff;
    stroke-width: 1;
    stroke-opacity: 0.135;
}

.globe-grid-line.major {
    stroke-opacity: 0.19;
}

.globe-axis {
    fill: none;
    stroke: #7cebfa;
    stroke-width: 0.8;
    stroke-opacity: 0.18;
    stroke-dasharray: 2 9;
}

.globe-rim {
    fill: none;
    stroke: rgba(114, 240, 253, 0.42);
    stroke-width: 1.15;
}

.globe-rim-soft {
    fill: none;
    stroke: rgba(69, 206, 226, 0.16);
    stroke-width: 5;
}

.orbit-slow,
.orbit-reverse,
.orbit-fast,
.orbit-ticks {
    transform-box: fill-box;
    transform-origin: center;
}

.orbit-slow {
    animation: orbitSpin 92s linear infinite;
}

.orbit-reverse {
    animation: orbitSpinReverse 128s linear infinite;
}

.orbit-fast {
    animation: orbitSpin 68s linear infinite;
}

.orbit-ticks {
    animation: orbitSpinReverse 170s linear infinite;
}

.orbit-stroke {
    fill: none;
    stroke: url(#orbitStroke);
    stroke-width: 1.05;
    stroke-dasharray: 2 11;
}

.orbit-stroke-solid {
    fill: none;
    stroke: rgba(96, 229, 246, 0.15);
    stroke-width: 1;
}

.orbit-tick-stroke {
    fill: none;
    stroke: rgba(93, 227, 244, 0.24);
    stroke-width: 1.2;
    stroke-dasharray: 1 10;
}

.orbit-node {
    fill: #c8fbff;
}

.orbit-node.glow {
    filter: url(#softGlow);
}

.route {
    fill: none;
    stroke: url(#routeStroke);
    stroke-width: 1.05;
    stroke-dasharray: 2 8;
    animation: routeFlow 16s linear infinite;
}

.node-ring {
    fill: none;
    stroke: rgba(118, 239, 253, 0.45);
    stroke-width: 1;
    transform-box: fill-box;
    transform-origin: center;
    animation: nodePing 5.4s ease-out infinite;
    animation-delay: var(--delay, 0s);
}

.node-core {
    fill: #dffdff;
    filter: url(#nodeGlow);
    animation: nodeBlink 5.4s ease-in-out infinite;
    animation-delay: var(--delay, 0s);
}

.globe-particle {
    fill: #8df3ff;
    opacity: 0.42;
    transform-box: fill-box;
    transform-origin: center;
    animation: globeParticleFloat 10s ease-in-out infinite;
    animation-delay: var(--delay, 0s);
}

.globe-ground-glow {
    fill: url(#groundGlow);
    opacity: 0.55;
    filter: url(#softGlow);
}

.globe-tag {
    position: absolute;
    display: flex;
    align-items: center;
    gap: 8px;
    color: rgba(142, 220, 232, 0.54);
    font-family: "Consolas", "SFMono-Regular", monospace;
    font-size: 8.5px;
    letter-spacing: 0.24em;
    line-height: 1;
    white-space: nowrap;
    pointer-events: none;
}

.globe-tag::before {
    content: "";
    width: 26px;
    height: 1px;
    background: linear-gradient(90deg, rgba(66, 232, 247, 0.5), rgba(66, 232, 247, 0.04));
}

.globe-tag::after {
    content: "";
    width: 4px;
    height: 4px;
    border: 1px solid rgba(66, 232, 247, 0.6);
    transform: rotate(45deg);
    box-shadow: 0 0 8px rgba(66, 232, 247, 0.25);
}

.globe-tag-a {
    top: 18%;
    right: 1%;
}

.globe-tag-b {
    bottom: 22%;
    left: 1%;
    flex-direction: row-reverse;
}

.globe-tag-b::before {
    background: linear-gradient(270deg, rgba(66, 232, 247, 0.5), rgba(66, 232, 247, 0.04));
}

.login-footer {
    position: fixed;
    left: 0;
    right: 0;
    bottom: 0;
    z-index: 40;
    padding: 24px clamp(24px, 5vw, 96px) 18px;
    background: linear-gradient(0deg, rgba(2, 8, 13, 0.78) 0%, transparent 100%);
    color: #547785;
    font-family: "Consolas", "SFMono-Regular", monospace;
    font-size: 9.5px;
    font-weight: 400;
    letter-spacing: 0.17em;
    text-align: center;
    pointer-events: none;
}

.login-footer::before {
    content: "";
    position: absolute;
    left: 15%;
    right: 15%;
    top: 6px;
    height: 1px;
    background: linear-gradient(90deg, transparent, rgba(64, 209, 230, 0.16), transparent);
}

@keyframes panelReveal {
    from { opacity: 0; transform: translateY(14px); }
    to { opacity: 1; transform: translateY(0); }
}

@keyframes globeReveal {
    from { opacity: 0; }
    to { opacity: 1; }
}

@keyframes globeFloat {
    0%, 100% { transform: translate3d(0, 0, 0); }
    50% { transform: translate3d(0, -9px, 0); }
}

@keyframes haloPulse {
    0%, 100% { opacity: 0.62; transform: scale(0.98); }
    50% { opacity: 0.92; transform: scale(1.03); }
}

@keyframes orbitSpin {
    to { transform: rotate(360deg); }
}

@keyframes orbitSpinReverse {
    to { transform: rotate(-360deg); }
}

@keyframes nodePing {
    0% { opacity: 0.65; transform: scale(0.7); }
    55% { opacity: 0; transform: scale(2.4); }
    100% { opacity: 0; transform: scale(2.4); }
}

@keyframes nodeBlink {
    0%, 100% { opacity: 0.68; }
    50% { opacity: 1; }
}

@keyframes routeFlow {
    to { stroke-dashoffset: -240; }
}

@keyframes globeParticleFloat {
    0%, 100% { opacity: 0.18; transform: translate3d(0, 0, 0); }
    50% { opacity: 0.72; transform: translate3d(4px, -11px, 0); }
}

@keyframes particleFloat {
    0%, 100% { transform: translate3d(0, 0, 0); opacity: calc(var(--o, 0.4) * 0.55); }
    50% { transform: translate3d(8px, -14px, 0); opacity: var(--o, 0.4); }
}

@media (max-width: 1180px) {
    .login-nav {
        padding-left: 40px;
        padding-right: 40px;
    }

    .login-nav::after {
        left: 40px;
        right: 40px;
    }

    .stMainBlockContainer,
    .block-container {
        padding-left: 40px !important;
        padding-right: 40px !important;
    }

    .globe-stage, .st-key-globe_visual {
        width: min(100%, 650px, 72vh);
    }

    .login-footer {
        padding-left: 40px;
        padding-right: 40px;
    }
}

@media (max-width: 980px) {
    .login-nav-links {
        display: none;
    }

    [data-testid="stHorizontalBlock"]:has(> [data-testid="stColumn"] .st-key-login_panel) {
        flex-direction: column !important;
        flex-wrap: nowrap !important;
        height: auto !important;
        gap: 24px !important;
    }

    [data-testid="stHorizontalBlock"]:has(> [data-testid="stColumn"] .st-key-login_panel) > [data-testid="stColumn"] {
        width: 100% !important;
        max-width: 100% !important;
        flex: 0 0 auto !important;
        min-width: 0 !important;
    }

    .st-key-login_panel [data-testid="stHorizontalBlock"] {
        flex-wrap: nowrap !important;
    }

    .st-key-login_panel [data-testid="stHorizontalBlock"] > [data-testid="stColumn"] {
        width: auto !important;
        min-width: 0 !important;
        flex-basis: 0 !important;
    }

    .st-key-login_panel [data-testid="stHorizontalBlock"] > [data-testid="stColumn"]:first-child {
        flex-grow: 0.82 !important;
    }

    .st-key-login_panel [data-testid="stHorizontalBlock"] > [data-testid="stColumn"]:last-child {
        flex-grow: 1.18 !important;
    }

    .globe-stage, .st-key-globe_visual {
        width: min(46vw, 300px);
        opacity: 0.62;
    }

    [data-testid="stHorizontalBlock"]:has(.st-key-login_panel [data-testid="stAlert"]) > [data-testid="stColumn"]:has(.st-key-globe_visual),
    [data-testid="stHorizontalBlock"]:has(.forgot[open]) > [data-testid="stColumn"]:has(.st-key-globe_visual) {
        display: none !important;
    }

    .st-key-login_panel {
        margin-top: 2px;
    }

    .stMainBlockContainer,
    .block-container {
        padding-top: 108px !important;
        padding-bottom: 96px !important;
        justify-content: flex-start !important;
    }
}

@media (max-width: 980px) and (max-height: 850px) and (min-width: 701px) {
    [data-testid="stHorizontalBlock"]:has(.st-key-login_panel) > [data-testid="stColumn"]:has(.st-key-globe_visual) {
        display: none !important;
    }
}

@media (max-width: 700px) {
    .login-nav {
        height: 72px;
        padding-left: 20px;
        padding-right: 20px;
    }

    .login-nav::after {
        left: 20px;
        right: 20px;
    }

    .brand-mark,
    .brand-mark svg {
        width: 36px;
        height: 36px;
        flex-basis: 36px;
    }

    .brand-title {
        font-size: 14px;
        letter-spacing: 0.14em;
    }

    .brand-subtitle {
        font-size: 6.8px;
        letter-spacing: 0.24em;
    }

    .stMainBlockContainer,
    .block-container {
        padding-left: 18px !important;
        padding-right: 18px !important;
        padding-top: 94px !important;
        padding-bottom: 56px !important;
    }

    [data-testid="stHorizontalBlock"]:has(> [data-testid="stColumn"] .st-key-login_panel) {
        gap: 16px !important;
    }

    .st-key-login_panel {
        max-width: 100%;
        padding: 26px 22px 22px;
    }

    .login-title {
        font-size: 30px !important;
    }

    .globe-stage, .st-key-globe_visual {
        width: min(52vw, 190px);
        opacity: 0.62;
        margin-top: 0;
    }

    .globe-tag {
        display: none;
    }

    .login-footer {
        padding: 22px 16px 16px;
        font-size: 8px;
        letter-spacing: 0.1em;
    }

    .login-footer::before {
        left: 8%;
        right: 8%;
    }

    .cyber-floor {
        bottom: -24vh;
        opacity: 0.26;
    }

    .cyber-horizon {
        bottom: 12vh;
    }
}

@media (max-width: 460px) {
    .brand-subtitle {
        display: none;
    }

    .st-key-login_panel {
        padding: 24px 18px 20px;
    }

    .login-title {
        font-size: 27px !important;
    }

    .login-subtitle {
        font-size: 11.5px !important;
    }

    .st-key-login_panel [data-testid="stTextInputRootElement"] {
        min-height: 46px !important;
    }

    .forgot-note {
        width: auto;
    }

    .globe-stage, .st-key-globe_visual {
        width: min(46vw, 172px);
        opacity: 0.5;
    }

    .security-strip {
        font-size: 8.5px;
        letter-spacing: 0.08em;
        gap: 5px;
    }
}

@media (max-height: 780px) and (min-width: 981px) {
    .login-nav {
        height: 74px;
    }

    .stMainBlockContainer,
    .block-container {
        padding-top: 82px !important;
        padding-bottom: 76px !important;
    }

    .st-key-login_panel {
        padding-top: 24px;
        padding-bottom: 22px;
    }

    .login-heading {
        margin-bottom: 0.65rem;
    }

    .login-heading-rule {
        margin-bottom: 11px;
    }

    .globe-stage, .st-key-globe_visual {
        width: min(100%, 610px, 69vh);
    }

    .login-footer {
        padding-bottom: 14px;
    }
}

@media (prefers-reduced-motion: reduce) {
    .st-key-login_panel,
    .globe-stage,
    .st-key-globe_visual,
    .st-key-globe_visual img,
    .globe-halo,
    .orbit-slow,
    .orbit-reverse,
    .orbit-fast,
    .orbit-ticks,
    .node-ring,
    .node-core,
    .route,
    .globe-particle,
    .cyber-particles i {
        animation: none !important;
    }

    .st-key-login_panel [data-testid="stButton"] button,
    .forgot summary {
        transition: none !important;
    }
}
</style>
"""

_LOGIN_ATMOSPHERE = """
<div class="cyber-bg" aria-hidden="true">
    <div class="bg-grid"></div>
    <div class="bg-orbit bg-orbit-a"></div>
    <div class="bg-orbit bg-orbit-b"></div>
    <div class="bg-line bg-line-a"></div>
    <div class="bg-line bg-line-b"></div>
    <div class="bg-line bg-line-c"></div>
    <div class="cyber-particles">
        <i style="left: 4%; top: 22%; --o: 0.32; --dur: 13s; --delay: -2s;"></i>
        <i style="left: 12%; top: 64%; --o: 0.26; --dur: 16s; --delay: -7s;"></i>
        <i style="left: 19%; top: 38%; --o: 0.38; --dur: 11s; --delay: -4s;"></i>
        <i style="left: 28%; top: 81%; --o: 0.2; --dur: 18s; --delay: -9s;"></i>
        <i style="left: 35%; top: 16%; --o: 0.28; --dur: 14s; --delay: -5s;"></i>
        <i style="left: 47%; top: 72%; --o: 0.24; --dur: 15s; --delay: -1s;"></i>
        <i style="left: 55%; top: 29%; --o: 0.34; --dur: 12s; --delay: -8s;"></i>
        <i style="left: 64%; top: 84%; --o: 0.18; --dur: 17s; --delay: -3s;"></i>
        <i style="left: 72%; top: 18%; --o: 0.3; --dur: 13s; --delay: -6s;"></i>
        <i style="left: 81%; top: 57%; --o: 0.4; --dur: 10s; --delay: -2s;"></i>
        <i style="left: 88%; top: 34%; --o: 0.24; --dur: 16s; --delay: -10s;"></i>
        <i style="left: 94%; top: 76%; --o: 0.28; --dur: 14s; --delay: -4s;"></i>
    </div>
    <div class="cyber-floor"></div>
    <div class="cyber-horizon"></div>
    <div class="cyber-vignette"></div>
</div>
"""

_BRAND_NAV = """
<header class="login-nav">
    <div class="login-brand">
        <span class="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 44 44" fill="none" xmlns="http://www.w3.org/2000/svg">
                <path d="M22 3.5 37.5 12.2v19.6L22 40.5 6.5 31.8V12.2L22 3.5Z" stroke="#45e5f6" stroke-width="1.1" opacity=".85"/>
                <path d="M22 9.2 32.5 15v13L22 33.8 11.5 28V15L22 9.2Z" stroke="#8df4ff" stroke-width=".7" opacity=".3"/>
                <path d="m15.8 22.1 4.1 4.1 8.4-8.5" stroke="#8df4ff" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>
                <circle cx="22" cy="3.5" r="1.5" fill="#b6fbff"/>
                <circle cx="22" cy="40.5" r="1.2" fill="#45e5f6" opacity=".7"/>
            </svg>
        </span>
        <span class="brand-copy">
            <span class="brand-title">INSIGHT <b>SOC</b></span>
            <span class="brand-subtitle">USER BEHAVIOR ANALYTICS</span>
        </span>
    </div>
    <nav class="login-nav-links" aria-label="Primary navigation">
        <span class="nav-link current">Home</span>
        <span class="nav-link">Platform</span>
        <span class="nav-link">Security</span>
        <span class="nav-link">About</span>
    </nav>
</header>
"""

_GLOBE = """
<svg class="globe-svg" viewBox="0 0 760 760" width="760" height="760" xmlns="http://www.w3.org/2000/svg" focusable="false" role="img" aria-label="Animated global threat sensor globe">
    <style>
        .globe-svg { background: transparent; }
        .globe-halo { transform-box: fill-box; transform-origin: center; animation: haloPulse 9s ease-in-out infinite; }
        .globe-grid-line { fill: none; stroke: #b9f7ff; stroke-width: 1; stroke-opacity: .135; }
        .globe-grid-line.major { stroke-opacity: .19; }
        .globe-axis { fill: none; stroke: #7cebfa; stroke-width: .8; stroke-opacity: .18; stroke-dasharray: 2 9; }
        .globe-rim { fill: none; stroke: rgba(114,240,253,.42); stroke-width: 1.15; }
        .globe-rim-soft { fill: none; stroke: rgba(69,206,226,.16); stroke-width: 5; }
        .orbit-slow, .orbit-reverse, .orbit-fast, .orbit-ticks { transform-box: view-box; transform-origin: 380px 372px; }
        .orbit-slow { animation: orbitSpin 92s linear infinite; }
        .orbit-reverse { animation: orbitSpinReverse 128s linear infinite; }
        .orbit-fast { animation: orbitSpin 68s linear infinite; }
        .orbit-ticks { animation: orbitSpinReverse 170s linear infinite; }
        .orbit-stroke { fill: none; stroke: url(#orbitStroke); stroke-width: 1.05; stroke-dasharray: 2 11; }
        .orbit-stroke-solid { fill: none; stroke: rgba(96,229,246,.15); stroke-width: 1; }
        .orbit-tick-stroke { fill: none; stroke: rgba(93,227,244,.24); stroke-width: 1.2; stroke-dasharray: 1 10; }
        .orbit-node { fill: #c8fbff; }
        .orbit-node.glow { filter: url(#softGlow); }
        .route { fill: none; stroke: url(#routeStroke); stroke-width: 1.05; stroke-dasharray: 2 8; animation: routeFlow 16s linear infinite; }
        .node-ring { fill: none; stroke: rgba(118,239,253,.45); stroke-width: 1; transform-box: fill-box; transform-origin: center; animation: nodePing 5.4s ease-out infinite; animation-delay: var(--delay, 0s); }
        .node-core { fill: #dffdff; filter: url(#nodeGlow); animation: nodeBlink 5.4s ease-in-out infinite; animation-delay: var(--delay, 0s); }
        .globe-particle { fill: #8df3ff; opacity: .42; transform-box: fill-box; transform-origin: center; animation: globeParticleFloat 10s ease-in-out infinite; animation-delay: var(--delay, 0s); }
        .globe-ground-glow { fill: url(#groundGlow); opacity: .55; filter: url(#softGlow); }
        .globe-tag text { fill: rgba(142,220,232,.52); font-family: "Consolas", "SFMono-Regular", monospace; font-size: 8.5px; letter-spacing: .22em; }
        .globe-tag line { stroke: rgba(66,232,247,.4); stroke-width: .8; }
        .globe-tag rect { fill: none; stroke: rgba(66,232,247,.55); stroke-width: .8; }
        @keyframes haloPulse { 0%, 100% { opacity: .62; transform: scale(.985); } 50% { opacity: .92; transform: scale(1.025); } }
        @keyframes orbitSpin { to { transform: rotate(360deg); } }
        @keyframes orbitSpinReverse { to { transform: rotate(-360deg); } }
        @keyframes nodePing { 0% { opacity: .65; transform: scale(.7); } 55%, 100% { opacity: 0; transform: scale(2.4); } }
        @keyframes nodeBlink { 0%, 100% { opacity: .68; } 50% { opacity: 1; } }
        @keyframes routeFlow { to { stroke-dashoffset: -240; } }
        @keyframes globeParticleFloat { 0%, 100% { opacity: .18; transform: translate3d(0,0,0); } 50% { opacity: .72; transform: translate3d(4px,-11px,0); } }
        @media (prefers-reduced-motion: reduce) {
            .globe-halo, .orbit-slow, .orbit-reverse, .orbit-fast, .orbit-ticks, .node-ring, .node-core, .route, .globe-particle { animation: none !important; }
        }
        @media (max-width: 540px) { .globe-tag { opacity: .55; } }
    </style>
    <defs>
            <radialGradient id="sphereCore" cx="35%" cy="28%" r="76%">
                <stop offset="0%" stop-color="#c6fcff" stop-opacity=".95"/>
                <stop offset="14%" stop-color="#61e1f8" stop-opacity=".9"/>
                <stop offset="34%" stop-color="#1c9fc9" stop-opacity=".82"/>
                <stop offset="61%" stop-color="#0a5478" stop-opacity=".88"/>
                <stop offset="84%" stop-color="#052c43" stop-opacity=".96"/>
                <stop offset="100%" stop-color="#02121e" stop-opacity="1"/>
            </radialGradient>
            <radialGradient id="sphereGlow" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stop-color="#43e4f8" stop-opacity=".2"/>
                <stop offset="48%" stop-color="#2cc7e2" stop-opacity=".1"/>
                <stop offset="75%" stop-color="#1488a8" stop-opacity=".03"/>
                <stop offset="100%" stop-color="#0b4d66" stop-opacity="0"/>
            </radialGradient>
            <radialGradient id="sphereShade" cx="70%" cy="76%" r="74%">
                <stop offset="0%" stop-color="#00070d" stop-opacity=".72"/>
                <stop offset="44%" stop-color="#00070d" stop-opacity=".3"/>
                <stop offset="100%" stop-color="#00070d" stop-opacity="0"/>
            </radialGradient>
            <radialGradient id="groundGlow" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stop-color="#36d9ef" stop-opacity=".28"/>
                <stop offset="55%" stop-color="#148fae" stop-opacity=".12"/>
                <stop offset="100%" stop-color="#0a5b72" stop-opacity="0"/>
            </radialGradient>
            <linearGradient id="orbitStroke" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stop-color="#21c7de" stop-opacity="0"/>
                <stop offset="38%" stop-color="#54ecfc" stop-opacity=".58"/>
                <stop offset="58%" stop-color="#9bf8ff" stop-opacity=".86"/>
                <stop offset="73%" stop-color="#54ecfc" stop-opacity=".32"/>
                <stop offset="100%" stop-color="#21c7de" stop-opacity="0"/>
            </linearGradient>
            <linearGradient id="routeStroke" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stop-color="#47eafc" stop-opacity=".04"/>
                <stop offset="45%" stop-color="#8cf7ff" stop-opacity=".55"/>
                <stop offset="100%" stop-color="#47eafc" stop-opacity=".04"/>
            </linearGradient>
            <linearGradient id="continentFill" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stop-color="#b4faff" stop-opacity=".3"/>
                <stop offset="100%" stop-color="#46cce4" stop-opacity=".12"/>
            </linearGradient>
            <pattern id="dotField" width="15" height="15" patternUnits="userSpaceOnUse">
                <circle cx="2.2" cy="2.2" r=".85" fill="#b6f9ff" fill-opacity=".32"/>
            </pattern>
            <clipPath id="globeClip">
                <circle cx="380" cy="372" r="244"/>
            </clipPath>
            <filter id="softGlow" x="-60%" y="-60%" width="220%" height="220%">
                <feGaussianBlur stdDeviation="7" result="blur"/>
                <feMerge>
                    <feMergeNode in="blur"/>
                    <feMergeNode in="SourceGraphic"/>
                </feMerge>
            </filter>
            <filter id="nodeGlow" x="-120%" y="-120%" width="340%" height="340%">
                <feGaussianBlur stdDeviation="3.2" result="blur"/>
                <feMerge>
                    <feMergeNode in="blur"/>
                    <feMergeNode in="SourceGraphic"/>
                </feMerge>
            </filter>
            <radialGradient id="haloGlow" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stop-color="#38e4f9" stop-opacity=".18"/>
                <stop offset="46%" stop-color="#177d97" stop-opacity=".07"/>
                <stop offset="76%" stop-color="#0a3e50" stop-opacity=".02"/>
                <stop offset="100%" stop-color="#02121e" stop-opacity="0"/>
            </radialGradient>
        </defs>

        <circle class="globe-halo" cx="380" cy="372" r="330" fill="url(#haloGlow)"/>

        <ellipse class="globe-ground-glow" cx="380" cy="662" rx="270" ry="38"/>

        <g class="orbit-slow">
            <ellipse cx="380" cy="372" rx="328" ry="204" transform="rotate(-17 380 372)" class="orbit-stroke"/>
            <circle cx="708" cy="372" r="3.4" class="orbit-node glow"/>
            <circle cx="708" cy="372" r="8" fill="none" stroke="#8ff6ff" stroke-opacity=".22" stroke-width=".8"/>
        </g>

        <g class="orbit-reverse">
            <ellipse cx="380" cy="372" rx="304" ry="250" transform="rotate(27 380 372)" class="orbit-stroke-solid"/>
            <circle cx="84" cy="241" r="2.2" class="orbit-node"/>
            <circle cx="618" cy="550" r="2.8" class="orbit-node glow"/>
        </g>

        <g class="orbit-fast">
            <ellipse cx="380" cy="372" rx="286" ry="262" transform="rotate(67 380 372)" class="orbit-stroke"/>
            <circle cx="380" cy="110" r="2.4" class="orbit-node glow"/>
        </g>

        <g class="orbit-ticks">
            <circle cx="380" cy="372" r="298" class="orbit-tick-stroke"/>
            <circle cx="380" cy="372" r="318" fill="none" stroke="#60e4f7" stroke-opacity=".08" stroke-width=".7"/>
        </g>

        <circle cx="380" cy="372" r="252" fill="url(#sphereGlow)"/>

        <circle cx="380" cy="372" r="244" fill="url(#sphereCore)"/>
        <circle cx="380" cy="372" r="244" fill="url(#dotField)" opacity=".72"/>

        <g clip-path="url(#globeClip)">
            <g class="globe-grid-line">
                <ellipse cx="380" cy="372" rx="244" ry="34"/>
                <ellipse cx="380" cy="294" rx="232" ry="29"/>
                <ellipse cx="380" cy="220" rx="196" ry="24"/>
                <ellipse cx="380" cy="158" rx="128" ry="16"/>
                <ellipse cx="380" cy="450" rx="232" ry="29"/>
                <ellipse cx="380" cy="524" rx="196" ry="24"/>
                <ellipse cx="380" cy="586" rx="128" ry="16"/>
            </g>
            <g class="globe-grid-line major">
                <ellipse cx="380" cy="372" rx="68" ry="244"/>
                <ellipse cx="380" cy="372" rx="132" ry="244"/>
                <ellipse cx="380" cy="372" rx="196" ry="244"/>
                <ellipse cx="380" cy="372" rx="238" ry="244"/>
            </g>
            <g class="globe-axis">
                <ellipse cx="380" cy="372" rx="214" ry="244" transform="rotate(19 380 372)"/>
                <path d="M200 198C288 268 472 478 560 548"/>
            </g>
            <g fill="url(#continentFill)" opacity=".74">
                <path d="M257 254c22-25 61-34 91-24 21 7 22 26 44 32 22 6 39-8 54 3 18 13 10 35-5 48-17 15-39 11-53 26-15 16-9 39-31 46-24 8-48-9-54-27-6-20-26-29-40-45-15-17-24-41-6-59Z"/>
                <path d="M437 419c18-17 47-16 63-2 13 12 6 29 17 41 12 13 32 17 32 35 0 20-22 33-42 30-23-3-35-22-52-35-17-13-36-18-40-35-4-15 10-25 22-34Z"/>
                <path d="M282 465c11 8 12 23 6 35-4 9-17 16-26 11-9-4-11-17-7-27 5-11 16-23 27-19Z"/>
            </g>
            <g fill="none" stroke="#8ff6ff" stroke-opacity=".16" stroke-width="1">
                <path d="M296 270c36 19 59 54 68 96"/>
                <path d="M470 430c-27 17-62 27-99 31"/>
            </g>
            <circle cx="380" cy="372" r="244" fill="url(#sphereShade)"/>
        </g>

        <circle cx="380" cy="372" r="244" class="globe-rim-soft"/>
        <circle cx="380" cy="372" r="244" class="globe-rim"/>

        <g>
            <path class="route" d="M294 286C342 232 403 225 446 257"/>
            <path class="route" d="M300 438C362 486 436 500 506 462"/>
            <path class="route" d="M470 286C515 328 522 395 491 438"/>
            <path class="route" d="M269 392C293 350 340 318 381 308"/>
        </g>

        <g>
            <g style="--delay: 0s">
                <circle cx="294" cy="286" r="8.5" class="node-ring"/>
                <circle cx="294" cy="286" r="2.9" class="node-core"/>
            </g>
            <g style="--delay: -1.2s">
                <circle cx="446" cy="257" r="8.5" class="node-ring"/>
                <circle cx="446" cy="257" r="2.9" class="node-core"/>
            </g>
            <g style="--delay: -2.6s">
                <circle cx="506" cy="462" r="8.5" class="node-ring"/>
                <circle cx="506" cy="462" r="2.9" class="node-core"/>
            </g>
            <g style="--delay: -3.4s">
                <circle cx="300" cy="438" r="8.5" class="node-ring"/>
                <circle cx="300" cy="438" r="2.9" class="node-core"/>
            </g>
            <g style="--delay: -4.1s">
                <circle cx="470" cy="286" r="8.5" class="node-ring"/>
                <circle cx="470" cy="286" r="2.9" class="node-core"/>
            </g>
            <g style="--delay: -1.8s">
                <circle cx="381" cy="308" r="8.5" class="node-ring"/>
                <circle cx="381" cy="308" r="2.9" class="node-core"/>
            </g>
            <g style="--delay: -3s">
                <circle cx="491" cy="438" r="8.5" class="node-ring"/>
                <circle cx="491" cy="438" r="2.9" class="node-core"/>
            </g>
        </g>

        <g>
            <circle cx="155" cy="148" r="1.8" class="globe-particle" style="--delay: -1s"/>
            <circle cx="611" cy="158" r="2.2" class="globe-particle" style="--delay: -3.5s"/>
            <circle cx="655" cy="286" r="1.5" class="globe-particle" style="--delay: -6s"/>
            <circle cx="668" cy="512" r="2" class="globe-particle" style="--delay: -2.2s"/>
            <circle cx="567" cy="632" r="1.6" class="globe-particle" style="--delay: -4.8s"/>
            <circle cx="190" cy="566" r="2.2" class="globe-particle" style="--delay: -7.1s"/>
            <circle cx="112" cy="418" r="1.5" class="globe-particle" style="--delay: -5.4s"/>
            <circle cx="238" cy="110" r="1.7" class="globe-particle" style="--delay: -2.8s"/>
            <circle cx="525" cy="88" r="1.4" class="globe-particle" style="--delay: -8s"/>
            <circle cx="702" cy="622" r="1.7" class="globe-particle" style="--delay: -1.8s"/>
        </g>

        <g fill="none" stroke="#68e8f9" stroke-opacity=".14">
            <path d="M380 66v22"/>
            <path d="M380 662v22"/>
            <path d="M74 372h22"/>
            <path d="M664 372h22"/>
        </g>

        <g class="globe-tag globe-tag-a" aria-hidden="true">
            <line x1="492" y1="150" x2="530" y2="150"/>
            <rect x="535" y="146.5" width="7" height="7" transform="rotate(45 538.5 150)"/>
            <text x="548" y="153">GLOBAL SENSOR GRID</text>
        </g>
        <g class="globe-tag globe-tag-b" aria-hidden="true">
            <text x="66" y="552">THREAT TELEMETRY</text>
            <rect x="198" y="545.5" width="6" height="6" transform="rotate(45 201 548.5)"/>
            <line x1="210" y1="548.5" x2="244" y2="548.5"/>
        </g>
    </svg>
"""

_PANEL_HEADER = """
<div class="login-heading">
    <div class="login-heading-rule" aria-hidden="true"><i></i><i></i><i></i></div>
    <h1 class="login-title">Welcome</h1>
    <p class="login-subtitle">Sign in to your security dashboard</p>
</div>
"""

_FORGOT_PASSWORD = """
<div class="forgot-wrap">
    <details class="forgot">
        <summary>Forgot password?</summary>
        <div class="forgot-note">Password recovery is managed by your SOC administrator.</div>
    </details>
</div>
"""

_SECURITY_NOTICE = """
<div class="security-strip">
    <svg viewBox="0 0 16 16" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
        <rect x="3.2" y="7.1" width="9.6" height="6.3" rx="1.1" stroke="currentColor" stroke-width="1.1"/>
        <path d="M5.7 7.1V5.3a2.3 2.3 0 0 1 4.6 0v1.8" stroke="currentColor" stroke-width="1.1" stroke-linecap="round"/>
        <circle cx="8" cy="10.1" r=".9" fill="currentColor"/>
    </svg>
    <span>Secure Access <span class="security-sep">|</span> SOC Monitoring Platform</span>
</div>
"""

_LOGIN_FOOTER = """
<div class="login-footer">&copy; 2026 INSIGHT SOC | Insider Threat Detection System</div>
"""


def login():
    st.markdown(_LOGIN_CSS, unsafe_allow_html=True)
    st.markdown(_LOGIN_ATMOSPHERE + _BRAND_NAV, unsafe_allow_html=True)

    expected_username = _credential("username", "SOC_USERNAME")
    expected_password = _credential("password", "SOC_PASSWORD")
    auth_configured = bool(expected_username and expected_password)

    panel_col, visual_col = st.columns(
        [0.92, 1.08],
        gap="large",
        vertical_alignment="center",
    )

    with panel_col:
        with st.container(key="login_panel"):
            st.markdown(_PANEL_HEADER, unsafe_allow_html=True)

            username = st.text_input(
                "Username",
                placeholder="Enter your username",
                key="login_username",
                icon=":material/person:",
                autocomplete="username",
            )

            password = st.text_input(
                "Password",
                placeholder="Enter your password",
                type="password",
                key="login_password",
                icon=":material/lock:",
                autocomplete="current-password",
            )

            remember_col, forgot_col = st.columns(
                [0.82, 1.18],
                gap="small",
                vertical_alignment="top",
            )

            with remember_col:
                remember_me = st.checkbox(
                    "Remember me",
                    key="remember_me",
                )

            with forgot_col:
                st.markdown(_FORGOT_PASSWORD, unsafe_allow_html=True)

            if st.button(
                "SIGN IN",
                type="primary",
                use_container_width=True,
                key="login_btn",
            ):
                authenticated = (
                    auth_configured
                    and hmac.compare_digest(username, expected_username)
                    and hmac.compare_digest(password, expected_password)
                )
                if authenticated:
                    st.session_state['logged_in'] = True
                    st.session_state['login_error'] = None
                    st.rerun()
                elif not auth_configured:
                    st.error(
                        "Authentication is not configured. Set "
                        "[auth] username/password in .streamlit/secrets.toml "
                        "or the SOC_USERNAME/SOC_PASSWORD environment variables."
                    )
                else:
                    st.error("Invalid username or password")

            st.markdown(_SECURITY_NOTICE, unsafe_allow_html=True)

    with visual_col:
        with st.container(key="globe_visual"):
            st.image(_GLOBE, width="stretch")

    st.markdown(_LOGIN_FOOTER, unsafe_allow_html=True)
