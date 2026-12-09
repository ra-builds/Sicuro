"""
testset.py - 60 test messages for Sicuro?

Each case is: (split, label, text, expected_urls)
  split  : "dev"    = you may look at failures and tune your rules with these
           "hidden" = DO NOT tune on these. Run them only at the end (Phase E1)
  label  : "scam" or "safe"  (what the message really is)
  expected_urls : links the extractor must find (after normalization)

All domains of scam messages are INVENTED for testing. The tests never
contact them and never call VirusTotal.
"""

CASES = [
    # ---------------- SCAM (dev, 20) ----------------
    ("dev", "scam", "Poste Italiane: Il tuo pacco è bloccato. Paga €2 qui: http://posta-fake.com",
     ["http://posta-fake.com"]),
    ("dev", "scam", "Poste Italiane: la tua carta Postepay è stata bloccata. Sblocca ora: https://postepay-sblocco.top/login",
     ["https://postepay-sblocco.top/login"]),
    ("dev", "scam", "INPS: hai diritto a un rimborso di 342,50€. Richiedilo entro 24 ore su inps-rimborso.icu/richiesta",
     ["https://inps-rimborso.icu/richiesta"]),
    ("dev", "scam", "Agenzia delle Entrate: rimborso fiscale disponibile. Accedi: http://agenziaentrate-rimborsi.xyz/accedi.",
     ["http://agenziaentrate-rimborsi.xyz/accedi"]),
    ("dev", "scam", "Intesa Sanpaolo: accesso sospetto al tuo conto. Verifica subito: https://intesa-sicurezza.click/verifica",
     ["https://intesa-sicurezza.click/verifica"]),
    ("dev", "scam", "UniCredit: il tuo conto verrà sospeso. Conferma i dati qui -> http://unicredit-conferma.online",
     ["http://unicredit-conferma.online"]),
    ("dev", "scam", "BRT: pacco in giacenza, paga 1,99€ per la consegna: brt-consegna.top/pay",
     ["https://brt-consegna.top/pay"]),
    ("dev", "scam", "GLS: impossibile consegnare il pacco. Riprogramma: gls-italy-delivery.shop/riprogramma",
     ["https://gls-italy-delivery.shop/riprogramma"]),
    ("dev", "scam", "DHL: il tuo pacco è fermo in dogana. Paga i diritti doganali (2,50€): https://dhl-dogana-pagamento.vip/",
     ["https://dhl-dogana-pagamento.vip/"]),
    ("dev", "scam", "Telepass: pedaggio non pagato. Evita la multa, paga qui: telepass-pedaggio.xyz",
     ["https://telepass-pedaggio.xyz"]),
    ("dev", "scam", "Hai una nuova notifica dalla tua banca, vedi: bit.ly/3xYzAbC",
     ["https://bit.ly/3xYzAbC"]),
    ("dev", "scam", "ENEL Energia: bolletta scaduta, il contatore sarà sospeso. Paga ora: http://enel-bolletta-urgente.icu/paga",
     ["http://enel-bolletta-urgente.icu/paga"]),
    ("dev", "scam", "Netflix: your payment failed. Update your billing info now: https://netflix-billing-update.click/login",
     ["https://netflix-billing-update.click/login"]),
    ("dev", "scam", "PayPal: abbiamo limitato il tuo account. Ripristina l'accesso: paypal-ripristino.top/account",
     ["https://paypal-ripristino.top/account"]),
    ("dev", "scam", "Amazon: ordine di 489€ in attesa. Se non sei stato tu annulla qui: http://amazon-annulla-ordine.xyz/cancel",
     ["http://amazon-annulla-ordine.xyz/cancel"]),
    ("dev", "scam", "Vinted: hai ricevuto un pagamento di 85€. Per ritirarlo conferma qui: vinted-pagamento.online/ritira",
     ["https://vinted-pagamento.online/ritira"]),
    ("dev", "scam", "Polizia Stradale: multa non pagata. Paga entro 24h per evitare sanzioni: http://multa-pagamento-it.top/pay",
     ["http://multa-pagamento-it.top/pay"]),
    ("dev", "scam", "Il tuo pacco è in arrivo, conferma la consegna: http://185.220.101.45/consegna/login",
     ["http://185.220.101.45/consegna/login"]),
    ("dev", "scam", "Gentile cliente (accedi qui: http://sicurezza-conto.top/x), grazie.",
     ["http://sicurezza-conto.top/x"]),
    ("dev", "scam", "Poste Italiane: verifica il tuo account su poste.it.verifica-account.xyz/login",
     ["https://poste.it.verifica-account.xyz/login"]),

    # ---------------- SCAM (hidden, 10) ----------------
    ("hidden", "scam", "SDA Express: il tuo pacco non può essere consegnato. Riprogramma: sda-riconsegna.top/ordine",
     ["https://sda-riconsegna.top/ordine"]),
    ("hidden", "scam", "Hai vinto un buono Esselunga da 500€! Ritira qui: https://esselunga-premio.click/vincita",
     ["https://esselunga-premio.click/vincita"]),
    ("hidden", "scam", "Gentile cliente, il suo conto Banco BPM è stato bloccato. Sblocca: bancobpm-sblocco.icu",
     ["https://bancobpm-sblocco.icu"]),
    ("hidden", "scam", "Ciao mamma, ho cambiato numero. Scrivimi su WhatsApp: wa-cambio-numero.top/chat",
     ["https://wa-cambio-numero.top/chat"]),
    ("hidden", "scam", "INPS: aggiorna i tuoi dati per l'assegno unico. https://inps-assegno-unico.xyz/aggiorna https://inps-assegno-unico.xyz/aggiorna",
     ["https://inps-assegno-unico.xyz/aggiorna"]),
    ("hidden", "scam", "Your parcel is on hold. Pay the 1.99 EUR fee here: royalmail-redelivery.top/pay",
     ["https://royalmail-redelivery.top/pay"]),
    ("hidden", "scam", "Fastweb: la tua offerta scade oggi. Rinnova subito: tinyurl.com/fw-rinnova",
     ["https://tinyurl.com/fw-rinnova"]),
    ("hidden", "scam", "Poste: conferma i dati su http://poste-conferma.top/a oppure su http://poste-conferma.xyz/b",
     ["http://poste-conferma.top/a", "http://poste-conferma.xyz/b"]),
    ("hidden", "scam", "Agenzia Entrate: ultimo avviso. Rimborso di 612€ - agenziaentrate-avviso.cfd/rimborso",
     ["https://agenziaentrate-avviso.cfd/rimborso"]),
    ("hidden", "scam", "Ti abbiamo inviato un codice. Inseriscilo qui entro 5 minuti: https://verifica-codice-sms.top/otp",
     ["https://verifica-codice-sms.top/otp"]),

    # ---------------- SAFE (dev, 20) ----------------
    ("dev", "safe", "https://www.google.com", ["https://www.google.com"]),
    ("dev", "safe", "https://www.poste.it/prodotti/postepay.html", ["https://www.poste.it/prodotti/postepay.html"]),
    ("dev", "safe", "www.inps.it", ["https://www.inps.it"]),
    ("dev", "safe", "https://www.agenziaentrate.gov.it/portale/", ["https://www.agenziaentrate.gov.it/portale/"]),
    ("dev", "safe", "https://it.wikipedia.org/wiki/Roma", ["https://it.wikipedia.org/wiki/Roma"]),
    ("dev", "safe", "https://www.amazon.it/dp/B08N5WRWNW", ["https://www.amazon.it/dp/B08N5WRWNW"]),
    ("dev", "safe", "https://www.youtube.com/watch?v=dQw4w9WgXcQ", ["https://www.youtube.com/watch?v=dQw4w9WgXcQ"]),
    ("dev", "safe", "https://www.corriere.it", ["https://www.corriere.it"]),
    ("dev", "safe", "Ciao, ecco la ricetta: https://www.giallozafferano.it/ricetta-carbonara.html grazie!",
     ["https://www.giallozafferano.it/ricetta-carbonara.html"]),
    ("dev", "safe", "Guarda questo video: https://www.youtube.com/watch?v=abc123.",
     ["https://www.youtube.com/watch?v=abc123"]),
    ("dev", "safe", "Il mio sito è marco-rossi.it, vieni a trovarci", ["https://marco-rossi.it"]),
    ("dev", "safe", "Orari della biblioteca: https://www.comune.milano.it/servizi/biblioteche",
     ["https://www.comune.milano.it/servizi/biblioteche"]),
    ("dev", "safe", "Puoi pagare sul sito ufficiale https://www.pagopa.gov.it", ["https://www.pagopa.gov.it"]),
    ("dev", "safe", "Link della riunione: https://meet.google.com/abc-defg-hij", ["https://meet.google.com/abc-defg-hij"]),
    # tricky safe messages: NO link inside, must not produce false links
    ("dev", "safe", "Scrivimi a mario.rossi@gmail.com quando puoi", []),
    ("dev", "safe", "Ci vediamo alle 10.30 in stazione", []),
    ("dev", "safe", "Il totale è 12.50 euro, ecc. grazie", []),
    ("dev", "safe", "Ho scattato la foto: IMG_2045.jpg e il documento.pdf", []),
    ("dev", "safe", "Appuntamento il 12.12.2026 alle 15.00", []),
    ("dev", "safe", "Ciao! Come stai? Tutto bene, grazie.", []),

    # ---------------- SAFE (hidden, 10) ----------------
    ("hidden", "safe", "https://www.bancaditalia.it/", ["https://www.bancaditalia.it/"]),
    ("hidden", "safe", "Vai su www.trenitalia.com per i biglietti.", ["https://www.trenitalia.com"]),
    ("hidden", "safe", "Contattami: giulia_bianchi@libero.it", []),
    ("hidden", "safe", "Prezzo: 1.299,00 euro", []),
    ("hidden", "safe", "Il file si chiama relazione_finale.docx", []),
    ("hidden", "safe", "Sito della Regione: https://www.regione.lombardia.it/wps/portal/site/regione-lombardia",
     ["https://www.regione.lombardia.it/wps/portal/site/regione-lombardia"]),
    ("hidden", "safe", "Ecco il link: (https://www.rai.it/)", ["https://www.rai.it/"]),
    ("hidden", "safe", "https://www.ansa.it/sito/notizie/cronaca/index.html",
     ["https://www.ansa.it/sito/notizie/cronaca/index.html"]),
    ("hidden", "safe", "Compleanno di Luca il 3.5 alle 20.00 a casa sua", []),
    ("hidden", "safe", "Per info chiama il 800 003 322, non serve cliccare nessun link.", []),
]