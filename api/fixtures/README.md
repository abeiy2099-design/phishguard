# Test and demo fixtures

Synthetic emails used by the test suite and by `DEMO_MODE`. Every domain and IP is fictional or reserved
for documentation (`.example`, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), except the deliberately
misspelled lookalike `paypa1-secure.com`, which is never looked up in demo mode. Attachments are placeholder
text, not real documents or malware. `live.json` holds the recorded domain-age, MX and threat-feed results
that replace network lookups in demo mode.

| File | Expected level |
|------|----------------|
| `clean_newsletter.eml` | low |
| `clean_colleague.eml` | low |
| `suspicious_parcel_shortener.eml` | medium |
| `phish_paypal_lookalike.eml` | high |
| `phish_m365_ip_link.eml` | high |
| `phish_invoice_attachment.eml` | high |
