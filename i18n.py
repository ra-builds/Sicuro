"""i18n.py - all texts of the app, in Italian and English."""

TEXT = {
    "Italiano": {
        "title": "🛡️ Sicuro?",
        "subtitle": "Controlla se un link è una truffa prima di cliccare.",
                "beta": "🧪 Versione beta: può sbagliare e non sostituisce il buon senso.",
        "privacy": (
            "🔒 **Non incollare dati personali** (password, IBAN, codici). "
            "Solo i link vengono inviati a VirusTotal, un servizio di sicurezza "
            "pubblico: il testo del messaggio non viene inviato. "
            "I link controllati possono essere visibili alla comunità di sicurezza."
        ),
        "input_label": "Incolla qui il link o il messaggio sospetto:",
        "button": "CONTROLLA",
        "empty_warning": "Per favore, incolla un link o un messaggio.",
        "no_link_warning": "Nessun link trovato nel testo.",
        "found_links": "Link trovati: {n}",
        "too_many": "Ho controllato solo i primi {n} link.",
        "loading": "Analisi in corso... può richiedere fino a 20 secondi.",
        "pending_title": "🟡 Analisi non ancora terminata.",
        "pending_text": "Abbiamo avviato un controllo ma non è finito. Riprova tra un minuto. Nel dubbio, non cliccare.",
        "danger_title": "🔴 ATTENZIONE: questo link è pericoloso!",
        "danger_text": "Non cliccare e non inserire mai dati personali o password su questo sito.",
        "short_title": "🟡 Link accorciato: destinazione nascosta.",
        "short_text": "Non possiamo vedere dove porta davvero. Non cliccare se il messaggio non è di una persona che conosci.",
        "unknown_title": "🟡 Link sconosciuto.",
        "unknown_text": "VirusTotal non ha mai visto questo link. Potrebbe essere una truffa nuova. Fai molta attenzione!",
        "safe_title": "🟢 Nessun problema noto.",
        "safe_text": "Questa NON è una garanzia: anche i siti nuovi possono essere truffe. Non inserire mai dati personali se non sei sicuro.",
        "err_rate": "Troppe richieste in questo momento. Aspetta un minuto e riprova.",
        "err_auth": "Problema di configurazione del servizio. Riprova più tardi.",
        "err_server": "Il servizio di controllo non risponde. Riprova più tardi.",
        "err_network": "Connessione lenta o assente. Riprova tra poco.",
        "err_nokey": "Chiave API mancante. Vedi README: crea .streamlit/secrets.toml.",
    },
    "English": {
        "title": "🛡️ Sicuro?",
        "subtitle": "Check if a link is a scam before clicking.",
                "beta": "🧪 Beta version: it can be wrong and does not replace common sense.",
        "privacy": (
            "🔒 **Do not paste personal data** (passwords, IBAN, codes). "
            "Only links are sent to VirusTotal, a public security service: "
            "the text of your message is not sent. "
            "Checked links may be visible to the security community."
        ),
        "input_label": "Paste the suspicious link or message here:",
        "button": "CHECK",
        "empty_warning": "Please paste a link or a message.",
        "no_link_warning": "No link found in the text.",
        "found_links": "Links found: {n}",
        "too_many": "Only the first {n} links were checked.",
        "loading": "Analyzing... this can take up to 20 seconds.",
        "pending_title": "🟡 Analysis not finished yet.",
        "pending_text": "We started a check but it has not finished. Try again in a minute. If in doubt, do not click.",
        "danger_title": "🔴 WARNING: this link is dangerous!",
        "danger_text": "Do not click, and never enter personal data or passwords on this site.",
        "short_title": "🟡 Shortened link: destination hidden.",
        "short_text": "We cannot see where it really goes. Do not click unless it comes from someone you know.",
        "unknown_title": "🟡 Unknown link.",
        "unknown_text": "VirusTotal has never seen this link. It could be a new scam. Be very careful!",
        "safe_title": "🟢 No known problems.",
        "safe_text": "This is NOT a guarantee: even new sites can be scams. Never enter personal data if you are not sure.",
        "err_rate": "Too many requests right now. Wait a minute and try again.",
        "err_auth": "Service configuration problem. Please try again later.",
        "err_server": "The checking service is not responding. Please try again later.",
        "err_network": "Slow or no connection. Please try again shortly.",
        "err_nokey": "API key missing. See README: create .streamlit/secrets.toml.",
    },
}
