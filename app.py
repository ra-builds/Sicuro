import streamlit as st

from i18n import TEXT
from logic.domain_analysis import analyze_domain
from logic.extractor import MAX_LINKS, extract_links
from logic.rdap import AgeResult, domain_age
from logic.scoring import score, worst
from logic.share import whatsapp_link
from logic.text_analysis import analyze_text
from logic.ui_helpers import stretch
from logic.virustotal import check_url_with_scan

APP_URL = "https://sicuro-check.streamlit.app"

st.set_page_config(page_title="Sicuro?", page_icon="🛡️")

# --- Bigger text and buttons: easier to read on a phone, also for older people ---
st.markdown(
    """
    <style>
    .stApp p, .stApp li, .stApp label { font-size: 1.12rem; line-height: 1.55; }
    .stApp textarea { font-size: 1.15rem !important; }
    .stApp .stButton button, .stApp .stLinkButton a {
        font-size: 1.25rem; padding: 0.75rem 1.2rem; width: 100%;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# --- Language selector (top right) ---
_, col2 = st.columns([3, 1])
with col2:
    lang = st.selectbox("🌐 Lingua / Language", list(TEXT.keys()),
                        label_visibility="collapsed")
t = TEXT[lang]

st.title(t["title"])
st.subheader(t["subtitle"])
st.caption(t["beta"])
st.info(t["privacy_short"])
with st.expander(t["privacy_more_title"]):
    st.write(t["privacy"])

# --- API key: ONLY from Streamlit secrets, never written in the code ---
try:
    API_KEY = st.secrets["VT_KEY"]
except (KeyError, FileNotFoundError):
    st.error(t["err_nokey"])
    st.stop()

ERROR_TEXT = {
    "rate_limited": "err_rate",
    "auth_error": "err_auth",
    "server_error": "err_server",
    "network_error": "err_network",
}


def show_verdict(verdict, vt):
    if verdict.level == "red":
        st.error(t["danger_title"])
        st.write(t["danger_text"])
    elif verdict.level == "yellow":
        st.warning(t["yellow_title"])
        st.write(t["yellow_text"])
    else:
        st.success(t["safe_title"])
        st.write(t["safe_text"])

    if verdict.reasons:
        st.markdown(f"**{t['why_title']}**")
        lines = [f"- {t['reasons'][r.code].format(v=r.value)}" for r in verdict.reasons]
        st.markdown("\n".join(lines))
    if vt.status in ERROR_TEXT:
        st.caption(t[ERROR_TEXT[vt.status]])


def show_todo(level):
    """'What to do now' box. Open for red, closed for yellow."""
    st.subheader(t["todo_title"])
    st.write(t["todo_never"])
    with st.expander(t["todo_clicked_title"], expanded=(level == "red")):
        st.markdown(t["todo_clicked"])
    with st.expander(t["todo_paid_title"], expanded=(level == "red")):
        st.markdown(t["todo_paid"])
    with st.expander(t["todo_report_title"]):
        st.markdown(t["todo_report"])


user_input = st.text_area(t["input_label"], height=150)

if stretch(st.button, t["button"], type="primary"):
    if not user_input.strip():
        st.warning(t["empty_warning"])
        st.stop()

    all_links = extract_links(user_input)
    if not all_links:
        st.warning(t["no_link_warning"])
        st.stop()

    links = all_links[:MAX_LINKS]
    st.caption(t["found_links"].format(n=len(all_links)))
    if len(all_links) > MAX_LINKS:
        st.caption(t["too_many"].format(n=MAX_LINKS))

    text_signals = analyze_text(user_input)   # the message text stays inside the app
    scans_left = 1   # a live scan costs 3 requests; the free key allows 4 per minute
    verdicts = []
    for link in links:
        st.code(link.url, language=None)  # shown as text, NOT clickable (safer)
        with st.spinner(t["loading"]):
            vt = check_url_with_scan(link.url, API_KEY, allow_scan=scans_left > 0)
            if vt.fresh_scan:
                scans_left -= 1
            domain = analyze_domain(link)
            if domain.is_official or domain.is_ip:
                age = AgeResult("unknown")           # no need to look it up
            else:
                age = domain_age(domain.registered_domain)
        verdict = score(link, vt, domain, age, text_signals)
        verdicts.append(verdict)
        show_verdict(verdict, vt)
        if vt.status == "rate_limited":
            break  # don't keep hammering the service

    overall = worst(verdicts)
    if overall.level != "green":
        show_todo(overall.level)
    # WhatsApp share: only a short text about the app, never the suspicious message or link
    share_text = t["share_" + overall.level].format(url=APP_URL)
    stretch(st.link_button, t["share_button"], whatsapp_link(share_text))
