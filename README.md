# email-security-utils

Abhängigkeitsfreie Parser und Krypto-Referenzfunktionen (Python & JavaScript/ESM) für E-Mail-Sicherheit und datensparsame Kommunikation:

- **DMARC-Record-Parser (`parse_dmarc`):** Zerlegt `v=DMARC1`-TXT-Records nach RFC 7489 (`p`, `sp`, `pct`, `rua`, `ruf`, `adkim`, `aspf`) und weist auf schwache Policies (`p=none`) oder fehlende Reporting-Adressen hin
- **SPF-Record-Parser (`parse_spf`):** Prüft `v=spf1`-Records nach RFC 7208, zählt DNS-Lookup-Mechanismen gegen das harte **10-Lookup-Limit** und bewertet den `all`-Qualifier (`-all`, `~all`, `?all`, `+all`)
- **AES-256-GCM Einmal-Notiz-Referenz (`encryptNote` / `decryptNote` in `email-sec.mjs`):** Minimalistische Referenz mit `node:crypto` / WebCrypto, bei der der Schlüssel ausschließlich im `#`-URL-Fragment liegt und den Server nicht erreicht

Passende kostenlose Web-Werkzeuge ohne Anmeldung:
- [DMARC-Checker](https://dmarc.moersbergerit.de/) – Clientseitige SPF-, DKIM- und DMARC-Prüfung per DNS-over-HTTPS
- [SealedInbox](https://sealedinbox.eu/) – Temporäre Empfangs-E-Mail-Adresse und Ende-zu-Ende-verschlüsselte [Einmal-Notiz](https://sealedinbox.eu/notiz/)
- [MailCheck](https://mailcheck.moersbergerit.de/) – Wegwerf-E-Mail- und Alias-Erkennung mit öffentlicher JSON-API

## Python-Beispiel

```python
from email_sec import parse_dmarc, parse_spf

print(parse_dmarc("v=DMARC1; p=reject; rua=mailto:dmarc@beispiel.de; adkim=s; aspf=s"))
print(parse_spf("v=spf1 include:_spf.beispiel.de mx -all"))
```

## JavaScript-Beispiel (ESM, Node 18+)

```js
import { parseDmarc, parseSpf, encryptEphemeralNote, decryptEphemeralNote } from "./email-sec.mjs";

const enc = encryptEphemeralNote("Einmaliges Passwort");
// enc.keyFragment bleibt im Browser-#Fragment; nur enc.payload geht an den Server
console.log(decryptEphemeralNote(enc.payload, enc.keyFragment));
```

## Tests ausführen

```bash
python3 -m unittest discover -s tests
node --test tests/test_email_sec.mjs
```

## Lizenz

MIT – siehe [`LICENSE`](LICENSE).
