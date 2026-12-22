# Email Header Analyzer

Reads the headers of a suspicious email and explains what looks wrong: failed authentication, mismatched addresses and lookalike domains. Python 3.9 or newer, no packages needed, and nothing leaves your computer.

## Usage

```bash
python email_analyzer.py message.eml
python email_analyzer.py message.eml --json
python email_analyzer.py --demo
```

Run it without a file to paste headers. In Gmail, use **Show original**. In Outlook, use **File > Properties > Internet headers**.

## Scoring

| Check | Points |
|---|---|
| DMARC failed | 40 |
| SPF failed / soft fail | 30 / 15 |
| DKIM failed | 30 |
| SPF, DKIM or DMARC missing or neutral | 10 each |
| Display name shows a different address | 25 |
| No authentication results at all | 20 |
| No From address | 20 |
| Reply-To goes to another domain | 20 |
| Encoded (punycode) sender domain | 15 |
| Return-Path uses another domain | 10 |

The total stops at 100.

| Score | Verdict |
|---|---|
| 70 and up | High |
| 40 to 69 | Medium |
| 10 to 39 | Low |
| Below 10 | Clean |

Only the top `Authentication-Results` header counts, because your own mail server adds it. A sender can forge the ones below it.

## Limits

It reads headers, not attachments or message text. A message from a hacked but genuine account can pass every check.

## Tests

```bash
python -m unittest
```

## Author

[Deekshant Dahal](https://deekshantdahal.com.np)
