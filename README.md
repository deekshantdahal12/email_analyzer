# 📧 Email Header Security Analyzer

> Forensic email analysis tool that parses headers to detect spoofing, phishing, and authentication failures through automated SPF/DKIM/DMARC validation and domain mismatch detection.

**Tech:** Python 3 · Regular Expressions · DNS/SMTP Header Parsing · SPF/DKIM/DMARC Protocol Analysis

---

## Overview

The **Email Header Security Analyzer** is a Python-based email forensics tool that evaluates the authenticity and security posture of emails by parsing raw headers. It extracts sender information, validates email authentication protocols (SPF, DKIM, DMARC), identifies suspicious relay IPs, detects Reply-To domain mismatches, and generates risk scores with actionable intelligence.

---

## Features

- **Authentication Protocol Validation**: Checks SPF, DKIM, and DMARC results from email headers
- **IP Address Extraction**: Identifies all sending/relay IPs from `Received` headers (filters private IPs)
- **Domain Mismatch Detection**: Flags when `Reply-To` domain differs from `From` domain (phishing indicator)
- **Risk Scoring System**: 0-100 scale with weighted penalties for authentication failures
- **Red Flag Reporting**: Lists all suspicious indicators with explanations
- **Threat Assessment**: Categorizes emails as High/Medium/Low risk with investigation guidance

---

## How It Works

The analyzer parses raw email headers and evaluates:

1. **SPF (Sender Policy Framework)**: Verifies sender IP is authorized to send from the domain
2. **DKIM (DomainKeys Identified Mail)**: Confirms message integrity and sender authenticity
3. **DMARC (Domain-based Message Authentication)**: Validates domain alignment with SPF/DKIM
4. **Reply-To Analysis**: Detects when attackers hide their real address in Reply-To field
5. **IP Reputation**: Extracts public IPs for follow-up investigation on threat feeds

---

## Risk Scoring

| Issue | Score Penalty | Severity |
|---|---|---|
| DMARC Fail | +40 points | Critical spoofing indicator |
| SPF Fail | +30 points | Sender not authorized |
| DKIM Fail | +30 points | Message modified or forged |
| Reply-To mismatch | +20 points | Phishing technique |
| SPF Neutral | +10 points | Weak sender policy |

### Assessment Thresholds
- **70-100**: HIGH RISK — Very likely phishing/spoofing
- **40-69**: MEDIUM RISK — Suspicious, investigate further
- **10-39**: LOW RISK — Minor issues detected
- **0-9**: CLEAN — No major issues

---

## Usage

### Method 1: Analyze Sample Header (In-Script)

Replace the `sample_header` variable with your email header:

```python
sample_header = """
From: "IT Security" <security@company-helpdesk.net>
To: employee@yourcompany.com
Subject: Urgent: Password Reset Required
Received: from mail.company-helpdesk.net (185.220.101.45)
  by mx.yourcompany.com
Received-SPF: fail
Authentication-Results: spf=fail; dkim=fail; dmarc=fail
Reply-To: attacker@gmail.com
"""

print_report(sample_header)
```

Run:
```bash
python email_analyzer.py
```

### Method 2: Paste Header Interactively

Modify the script to accept input:

```python
if __name__ == "__main__":
    print("Paste email header below (Ctrl+D when done):")
    import sys
    header = sys.stdin.read()
    print_report(header)
```

---

## Output Example

```
============================================================
         EMAIL SECURITY ANALYSIS REPORT
============================================================

From Domain:   company-helpdesk.net
Sending IPs:   185.220.101.45
SPF Result:    FAIL
DKIM Result:   FAIL
DMARC Result:  FAIL

Risk Score: 100/100
Assessment: HIGH RISK — Very likely phishing/spoofing

RED FLAGS DETECTED (4):
  ⚠️  SPF FAIL — Sender not authorized for this domain
  ⚠️  DKIM FAIL — Message was modified or spoofed
  ⚠️  DMARC FAIL — Email failed domain alignment check
  ⚠️  Reply-To domain mismatch: From=company-helpdesk.net Reply-To=gmail.com

IPs to investigate on AbuseIPDB/VirusTotal:
  → 185.220.101.45

============================================================
```

---

## How to Get Email Headers

### Gmail
1. Open the email
2. Click **⋮** (three dots) → **Show original**
3. Copy the text

### Outlook
1. Open the email
2. **File** → **Properties**
3. Copy text from **Internet headers** box

### Thunderbird
1. Right-click email → **View Source**
2. Copy all header text

### Webmail (Generic)
Look for **View Headers**, **Show Original**, or **Message Source** options

---

## Indicators of Phishing

✅ **Authentication Failures**: SPF/DKIM/DMARC all fail  
✅ **Reply-To Mismatch**: `From` shows `paypal.com`, `Reply-To` is `gmail.com`  
✅ **Suspicious IPs**: Sender IP from known malicious ASN  
✅ **Domain Typosquatting**: `paypa1.com` instead of `paypal.com`  
✅ **Generic Greetings**: "Dear Customer" instead of your name  

---

## Next Steps for Suspicious Emails

1. **Copy the sending IPs** from the report
2. **Check IPs on AbuseIPDB/VirusTotal** for reputation
3. **Look up the From domain**: Check if it was recently registered (whois lookup)
4. **Report phishing** to your SOC/IT team
5. **Do NOT click links** or download attachments from suspicious emails

---

## Integration with Other Tools

Combine with:
- **vt_checker.py**: Automatically check extracted IPs
- **AbuseIPDB API**: Validate IP reputation
- **WHOIS lookups**: Check domain registration dates
- **SIEM**: Parse headers at scale for automated alerting

---

## Notes

- Always analyze the **raw header**, not just the visible `From` field
- Some legitimate bulk email services may show SPF/DKIM warnings — context matters
- Private IPs (10.x, 192.168.x, 127.x) are filtered from IP extraction
- The tool does **not** connect to external APIs — purely offline header parsing
