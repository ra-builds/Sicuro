# Sicuro? 🛡️

**🇮🇹 Italiano:** strumento gratuito per controllare se un link o un SMS è una truffa *prima* di cliccare. Incolli il messaggio e ricevi 🔴 / 🟡 / 🟢, i motivi in parole semplici e cosa fare adesso. In italiano e in inglese, senza account e senza pubblicità.

**🇬🇧 English:** a free, bilingual (Italian/English) web app that checks whether a link or an SMS is likely a scam *before* you click, and explains why in plain language.

👉 **Try it:** https://sicuro-check.streamlit.app (free beta; the first visit can take a minute while the app wakes up)

💬 **Wrong result?** [Report it](https://forms.gle/swZ32RgsCY8CYsrYA) so the tool can improve.

> **Status: public beta.** It can be wrong and is never a guarantee of safety. Sicuro? is an independent project and is **not affiliated** with Poste Italiane, INPS, any bank or any courier. It is not professional security advice.

## What it does

- Paste a link or a whole SMS. The app finds the links inside the text, even without `http` (for example `bit.ly/abc`).
- It answers with a traffic light: 🔴 dangerous, 🟡 be careful, 🟢 no known problems (never a guarantee).
- It lists the main reasons in plain Italian or English ("Perché?") and shows a **"Cosa fare adesso"** guide: what to do if you clicked, if you entered card details or paid, and how to report it.
- Free. No account, no ads, no tracking. Links are shown as plain text and are never clickable.

## How it works

For each link the app combines several independent checks:

1. **Link extractor:** finds links with or without `http`, strips punctuation, ignores emails, dates and file names, and flags URL shorteners (the real destination is hidden).
2. **VirusTotal:** checks the link against many security engines. If VirusTotal has never seen it, the app submits it for a live scan (the `?query`, `#fragment` and `user:password@` parts are removed first).
3. **Domain analysis (`tldextract`):** official domain means the host *is* or *ends with* a known official domain, so `poste.it.hacker.com` is **not** official. It also looks for lookalike names and typos (`paypa1`), raw IP addresses, the `user@host` trick, special characters (punycode), scam-favoured endings and links without https.
4. **Domain age (RDAP):** under 30 days is *new*, 90 days or more is *old*. If the registry cannot answer, the age is *unknown*, and unknown never counts as old.
5. **Text signals:** six kinds of pressure (urgency, payment, threat, action, prize, "Hi mum, new number") plus brand mentions, in Italian and English. Brand names are never treated as scam words. The message text stays inside the app.
6. **Scoring engine:** rules are checked from top to bottom and the first match wins. In short:
   - 🟢 official brand domain with a clean VirusTotal result; or VirusTotal clean, domain at least 90 days old, no flags and no pressure in the message.
   - 🔴 two or more engines flag it; tricks such as an official name hidden inside a foreign address, `user@host` or a raw IP; one detection plus any other warning; a brand lookalike plus another warning; a new domain plus pressure; a message that speaks for a brand but links elsewhere; the "new number" trick with a link.
   - 🟡 shorteners, a single detection alone, and **anything unknown or unverified** (VirusTotal, domain age, scan still running, errors, daily limit).

**Golden rules:** green must be earned; unknown is never safe; a scan that finds nothing on a brand-new link is not proof of safety.

## Privacy

- The text of your message is analysed inside the app and is not sent to other services.
- Only the links go to VirusTotal, and only the domain name goes to a public RDAP registry service.
- A link that VirusTotal does not know is submitted for analysis and may become visible to the security community, which is why the query string is removed first.
- If you choose to send a report through the feedback form, use only what you are comfortable sharing and remove names, phone numbers, IBANs and passwords first.
- The VirusTotal key lives only in Streamlit secrets and is never committed.

## Results so far (read this carefully)

**Test set:** 79 messages, 42 scam and 37 safe. 59 are *dev* cases used to tune the rules and 20 are *hidden* cases that were evaluated **once**, at the end, with the rules frozen.

**Where the messages come from:** invented by AI assistants (most of them), three real fake SMS published by INPS on its anti-scam page, and one paraphrase of a fake INPS email. **None comes from live traffic.** VirusTotal and domain-age answers are *simulated* in the evaluation because the test domains are invented.

**Dev set (59 cases):**
- Scams with no outside data: 30 red, 2 yellow, **0 green** out of 32.
- Safe links on known, old sites: 18 of 18 green, **0 red**.
- Text signals alone flag 27 of 32 scams; domain signals alone flag 26 of 32. The two complement each other: the three real INPS SMS use plain-looking domains and are caught by the text rules.

**Hidden set (20 cases, run once):**
- All **10 scams ended red**, with no outside data and with a 5-day-old domain. None was green.
- None of the **5 safe messages with links** was red (5 green on known old sites; 5 yellow with no outside data).

**How much this proves:** not much yet. Ten scams is a small sample, so a perfect score only supports saying the miss rate is probably below about 30%. The rules and the hidden messages come from the same author and share vocabulary. Real-world accuracy is unknown until real messages are tested; the feedback form exists for that.

## Known limitations

- Not validated on real traffic yet. This is the biggest gap.
- A 🟢 is never a guarantee, and users may still over-trust it.
- **Italian `.it` domains have no age data** through the free registry service, so ordinary Italian sites that are not on the official list show 🟡.
- Free VirusTotal key: 4 requests per minute, 500 per day, **non-commercial use only**. This is why the tool is free, has no ads and no paid tier. The app protects the quota with per-visitor cooldowns and a daily budget.
- A fresh scan often finds nothing because engines have not seen the scam yet; domain and text signals matter for that reason.
- Single detections from VirusTotal are noisy, especially for shorteners.
- The official-domain list is hand-made and must be checked against each brand's real website.
- No checks yet for phone numbers, IBANs, screenshots or QR codes.
- Scammers adapt; the rules need regular updates from real messages.
- Streamlit Community Cloud puts idle apps to sleep after about 12 hours without visitors, and the address is a `streamlit.app` subdomain.

## Lessons learned (mistakes found and fixed)

- A random, never-seen link first came back 🟢. That led to the rule that unknown can never be safe and that green requires a known, old domain.
- A fake refund SMS ("Hai diritto a un rimborso… Compila il modulo…") scored only yellow, because "hai diritto" and "compila" were missing from the word lists.
- A formal-Italian variant ("lei ha diritto…") and "INPSinforma" (brand glued to another word) showed that patterns were too literal.
- "Ciao mamma" alone is a normal greeting; the "new number" trick is now detected by specific phrases and only when it comes with a link.
- Early on, the API key sat in a local script. It was rotated and moved to secrets before anything was pushed.

## Run locally

```
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .streamlit/secrets.toml.example .streamlit/secrets.toml
# edit .streamlit/secrets.toml and put your own VirusTotal key there
streamlit run app.py
```

## Tests

```
pip install pytest
python -m pytest -q
python tests/run_testset.py          # link extraction on the dev set
python tests/run_text_signals.py     # text signals alone
python tests/run_domain_signals.py   # domain signals alone
python tests/run_scoring.py          # the full engine, with simulated outside data
```

The `--hidden` option exists only for the single final evaluation. Do not tune rules against it.

## Project structure

- `app.py`: the Streamlit screen
- `app_settings.py`: app address and the feedback form link
- `i18n.py`: all Italian and English texts
- `logic/`: `extractor`, `virustotal`, `budget`, `guard`, `text_analysis`, `domain_analysis`, `rdap`, `scoring`, `share`, `ui_helpers`
- `tests/`: unit tests, the test set and the evaluation scripts

## Roadmap

1. Test on real messages (feedback form, public alerts) and publish updated numbers.
2. Screenshot upload with OCR for people who cannot copy an SMS.
3. A second threat-intelligence source after checking its terms and privacy impact.
4. Better handling of `.it` domains.
5. Phone-number and IBAN checks, and moderated community reports.
6. A landing page on its own domain.

## Disclaimer

Sicuro? gives an automated opinion based on public data and simple rules. It can be wrong. Never enter personal data on a site you are unsure about, and contact your bank or the institution using the official channels.

## License

MIT License. See the LICENSE file.
