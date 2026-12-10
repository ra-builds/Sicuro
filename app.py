import streamlit as st

from i18n import TEXT
from logic.extractor import MAX_LINKS, extract_links
from logic.virustotal import check_url_with_scan

st.set_page_config(page_title="Sicuro?", page_icon="🛡️")

# --- Language selector (top right) ---
_, col2 = st.columns([3, 1])
with col2:
    lang = st.selectbox("🌐 Lingua / Language", list(TEXT.keys()),
                        label_visibility="collapsed")
t = TEXT[lang]

st.title(t["title"])
st.subheader(t["subtitle"])
st.caption(t["beta"])
st.info(t["privacy"])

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


def show_verdict(link, result):
    """TEMPORARY simple rules. The real scoring engine comes in Phase C4."""
    if result.status in ERROR_TEXT:
        st.warning(t[ERROR_TEXT[result.status]])
    elif result.status == "found" and (result.malicious > 0 or result.suspicious > 0):
        st.error(t["danger_title"])
        st.write(t["danger_text"])
    elif link.is_shortener:
        st.warning(t["short_title"])
        st.write(t["short_text"])
    elif result.status == "pending":
        st.warning(t["pending_title"])
        st.write(t["pending_text"])
    elif result.status == "unknown":
        st.warning(t["unknown_title"])
        st.write(t["unknown_text"])
    else:  # found, nothing bad reported
        st.success(t["safe_title"])
        st.write(t["safe_text"])


user_input = st.text_area(t["input_label"], height=150)

if st.button(t["button"], type="primary"):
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

    scans_left = 1   # a live scan costs 3 requests; the free key allows 4 per minute
    for link in links:
        st.code(link.url, language=None)  # shown as text, NOT clickable (safer)
        with st.spinner(t["loading"]):
            result = check_url_with_scan(link.url, API_KEY, allow_scan=scans_left > 0)
        if result.fresh_scan:
            scans_left -= 1
        show_verdict(link, result)
        if result.status == "rate_limited":
            break  # don't keep hammering the service
