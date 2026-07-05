# ScamShield

A scam checker for messages, links, phone numbers, and QR codes. Paste something in, get a green/yellow/red score with clear reasons why. Built with plain HTML, CSS, and JavaScript — no build step, no backend required to run the demo.

## What it does right now

- **Message check** — scans pasted email/SMS/WhatsApp text for urgency language, requests for sensitive info (passwords, OTPs), payment-scam keywords (gift cards, crypto, wire transfers), generic greetings, and any suspicious links inside the text
- **Link check** — flags raw IP addresses instead of domains, URL shorteners, disposable-looking domain endings, lookalike brand domains (e.g. "paypal" in a non-PayPal domain), and excessive hyphens/subdomains
- **Phone number check** — flags repeating-digit patterns, numbers that don't match standard Cyprus formats, and unusually long numbers
- **QR code check** — decodes an uploaded QR image client-side (using the jsQR library) and runs the same link analysis on whatever it points to
- **Community reports** — anyone can flag a number or link as a scam; flagged items score higher automatically next time they're checked

Everything is scored with transparent, rule-based heuristics — not a black box. Reports are stored in the browser's `localStorage` for this demo.

## Running it locally

```bash
cd scamshield
python3 -m http.server 8000
```

Visit `http://localhost:8000`.

## Putting it on GitHub

```bash
cd scamshield
git init
git add .
git commit -m "Initial commit: ScamShield"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/scamshield.git
git push -u origin main
```

## Hosting for free with GitHub Pages

1. Push the repo (steps above)
2. **Settings → Pages** → Source: `Deploy from a branch`, branch `main`, folder `/ (root)`
3. Live at `https://YOUR-USERNAME.github.io/scamshield/`

---

## My honest thoughts on this idea

**Why it's a genuinely good pick:**
- Real, universal pain point — everyone gets scam texts now, so the "aha" moment is instant when you demo it
- Unlike SwapCy or Farmakia Live, this one doesn't need local network effects to be useful. It's useful to one person on day one.
- Low technical floor to get *something* working (this heuristic version), high technical ceiling to keep improving it — good for a long-term project you grow into

**Where it gets genuinely hard, and I want to be straight with you about this:**

1. **You can't actually auto-scan someone's real emails or WhatsApp messages.** This app works by someone *pasting* text in. To automatically read incoming messages, you'd need Gmail API access (possible, with permissions) — but WhatsApp specifically has no public API for reading a personal account's messages at all. Meta blocks this deliberately for privacy reasons. So "checks WhatsApp messages" in practice means "user copies and pastes the message," not silent background scanning. That's still useful, just worth knowing going in so you don't over-promise it in a pitch.

2. **Real phone number and URL reputation data costs money or requires partnerships.** Right now, the phone check is pattern-based guessing plus whatever your community reports — it has no access to real spam-caller databases (that's what Truecaller spent years and serious funding building). The link checker could get much stronger by calling Google's Safe Browsing API (free tier exists) instead of just pattern-matching — that's a great next step once you're ready to add an API key.

3. **A rule-based system will always miss well-written scams.** The heuristics catch sloppy, obvious scams well. A more sophisticated scammer who writes a clean, personalized message with no obvious red-flag words will slip through. The real upgrade path is sending the message text to an actual AI model (like Claude) to judge intent and tone, not just keyword-match — more accurate, but costs a small amount per check, so you'd need a plan for who pays for that at scale.

4. **Liability is a real thing to think about, not just a technicality.** If your app tells someone something is "safe" and it turns out to be a scam that costs them money, that's a bad outcome for them and a reputational risk for you. That's exactly why the footer and result text never say "guaranteed safe" — only "no red flags found." Keep that framing no matter how you evolve this.

**If I were you, next steps in order:**
1. Get 10 friends or family members to paste in real scam texts they've received and see how the heuristics do — this is free, fast validation
2. Add the Google Safe Browsing API for real link reputation (free tier, one API key)
3. Move community reports to a shared backend (Supabase) so everyone benefits from everyone else's reports, not just their own browser
4. Only once the above works well: explore an AI-based message analysis layer for the harder-to-detect scams

## Current limitations

- Reports and history are stored per-browser only (no shared backend yet)
- Phone and link reputation is heuristic-only, not backed by a verified scam database
- No automatic message scanning — this is a "paste and check" tool, not a background monitor
