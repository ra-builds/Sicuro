"""share.py - builds the WhatsApp share link (no network, no personal data)."""
from urllib.parse import quote


def whatsapp_link(message: str) -> str:
    """Link that opens WhatsApp with `message` ready to send.
    Only a short text about the app is shared, never the suspicious message or link."""
    return "https://wa.me/?text=" + quote(message, safe="")
