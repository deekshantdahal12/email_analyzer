import re
import socket
import requests

def analyze_header(header_text):
    """Analyze an email header for security issues"""
    
    results = {
        "from_domain": None,
        "sending_ips": [],
        "spf": None,
        "dkim": None,
        "dmarc": None,
        "risk_score": 0,
        "red_flags": [],
        "summary": ""
    }
    
    # Extract From domain
    from_match = re.search(r'From:.*?@([\w.-]+)', header_text, re.IGNORECASE)
    if from_match:
        results["from_domain"] = from_match.group(1)
    
    # Extract all IPs from Received headers
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    received_lines = re.findall(r'Received:.*?(?=Received:|$)', 
                                header_text, re.DOTALL | re.IGNORECASE)
    
    for line in received_lines:
        ips = re.findall(ip_pattern, line)
        for ip in ips:
            # Skip private/local IPs
            if not (ip.startswith('10.') or 
                    ip.startswith('192.168.') or 
                    ip.startswith('127.') or
                    ip == '0.0.0.0'):
                if ip not in results["sending_ips"]:
                    results["sending_ips"].append(ip)
    
    # Check SPF result
    spf_match = re.search(r'spf=(pass|fail|neutral|softfail|none)', 
                          header_text, re.IGNORECASE)
    if spf_match:
        results["spf"] = spf_match.group(1).lower()
    
    # Check DKIM result
    dkim_match = re.search(r'dkim=(pass|fail|none)', 
                           header_text, re.IGNORECASE)
    if dkim_match:
        results["dkim"] = dkim_match.group(1).lower()
    
    # Check DMARC result
    dmarc_match = re.search(r'dmarc=(pass|fail|none)', 
                            header_text, re.IGNORECASE)
    if dmarc_match:
        results["dmarc"] = dmarc_match.group(1).lower()
    
    # Calculate risk score and red flags
    if results["spf"] == "fail":
        results["risk_score"] += 30
        results["red_flags"].append("SPF FAIL — Sender not authorized for this domain")
    
    if results["dkim"] == "fail":
        results["risk_score"] += 30
        results["red_flags"].append("DKIM FAIL — Message was modified or spoofed")
    
    if results["dmarc"] == "fail":
        results["risk_score"] += 40
        results["red_flags"].append("DMARC FAIL — Email failed domain alignment check")
    
    if results["spf"] == "neutral":
        results["risk_score"] += 10
        results["red_flags"].append("SPF NEUTRAL — Domain has weak SPF policy")
    
    # Check for Reply-To mismatch
    reply_to = re.search(r'Reply-To:.*?@([\w.-]+)', header_text, re.IGNORECASE)
    if reply_to and results["from_domain"]:
        if reply_to.group(1) != results["from_domain"]:
            results["risk_score"] += 20
            results["red_flags"].append(
                f"Reply-To domain mismatch: From={results['from_domain']} "
                f"Reply-To={reply_to.group(1)}"
            )
    
    # Generate summary
    if results["risk_score"] >= 70:
        results["summary"] = "HIGH RISK — Very likely phishing/spoofing"
    elif results["risk_score"] >= 40:
        results["summary"] = "MEDIUM RISK — Suspicious, investigate further"
    elif results["risk_score"] >= 10:
        results["summary"] = "LOW RISK — Minor issues detected"
    else:
        results["summary"] = "CLEAN — No major issues detected"
    
    return results

def print_report(header_text):
    """Print a formatted security report"""
    results = analyze_header(header_text)
    
    print("\n" + "="*60)
    print("         EMAIL SECURITY ANALYSIS REPORT")
    print("="*60)
    
    print(f"\nFrom Domain:   {results['from_domain'] or 'Not found'}")
    print(f"Sending IPs:   {', '.join(results['sending_ips']) or 'None found'}")
    print(f"SPF Result:    {(results['spf'] or 'Not found').upper()}")
    print(f"DKIM Result:   {(results['dkim'] or 'Not found').upper()}")
    print(f"DMARC Result:  {(results['dmarc'] or 'Not found').upper()}")
    
    print(f"\nRisk Score: {results['risk_score']}/100")
    print(f"Assessment: {results['summary']}")
    
    if results["red_flags"]:
        print(f"\nRED FLAGS DETECTED ({len(results['red_flags'])}):")
        for flag in results["red_flags"]:
            print(f"  ⚠️  {flag}")
    
    if results["sending_ips"]:
        print(f"\nIPs to investigate on AbuseIPDB/VirusTotal:")
        for ip in results["sending_ips"]:
            print(f"  → {ip}")
    
    print("\n" + "="*60)

# Example usage:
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