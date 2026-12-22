"""Email header analyzer: scores a message for signs of spoofing or phishing.

Works offline. Reads a saved .eml file, a text file of headers, or stdin.
"""

import argparse
import ipaddress
import json
import re
import sys
from email.parser import Parser
from email.utils import parseaddr

AUTH_POINTS = {
    "spf": {"fail": 30, "softfail": 15, "neutral": 10, "none": 10, "permerror": 10},
    "dkim": {"fail": 30, "none": 10, "permerror": 10},
    "dmarc": {"fail": 40, "none": 10, "permerror": 10},
}
AUTH_MEANING = {
    ("spf", "fail"): "sending server is not authorised for this domain",
    ("spf", "softfail"): "sending server is probably not authorised",
    ("spf", "neutral"): "domain makes no statement about this server",
    ("dkim", "fail"): "signature is invalid, so the message may be altered or forged",
    ("dmarc", "fail"): "From domain does not align with SPF or DKIM",
}
NO_AUTH_POINTS = 20
REPLY_TO_POINTS = 20
RETURN_PATH_POINTS = 10
DISPLAY_NAME_POINTS = 25
PUNYCODE_POINTS = 15

DEMO_HEADER = """\
Received: from mail.company-helpdesk.net (185.220.101.45)
  by mx.yourcompany.com; Mon, 11 May 2026 09:14:02 +0000
Authentication-Results: mx.yourcompany.com; spf=fail; dkim=fail; dmarc=fail
From: "IT Security" <security@company-helpdesk.net>
To: employee@yourcompany.com
Reply-To: attacker@gmail.com
Subject: Urgent: Password Reset Required
"""


def domain_of(address_header):
    """Return the lower-case domain of an address header, or None."""
    address = parseaddr(address_header or "")[1]
    return address.rsplit("@", 1)[1].strip(".").lower() if "@" in address else None


def related(a, b):
    """True when two domains are equal or one is a subdomain of the other."""
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def public_ips(received_headers):
    """Public IPs from the 'from' half of each Received header, newest hop first."""
    found = []
    for header in received_headers:
        sender = re.sub("ipv6:", " ", re.split(r"\sby\s", header, maxsplit=1)[0], flags=re.I)
        for token in re.findall(r"[0-9A-Fa-f:.]{3,}", sender):
            try:
                ip = ipaddress.ip_address(token.strip("."))
            except ValueError:
                continue
            if ip.is_global and str(ip) not in found:
                found.append(str(ip))
    return found


def auth_results(message):
    """Read SPF, DKIM and DMARC from the newest Authentication-Results header.

    Older copies can be planted by the sender, so only the top one, added by
    the receiving server, is used.
    """
    headers = message.get_all("Authentication-Results", [])
    top = re.sub(r"\([^)]*\)", "", headers[0]) if headers else ""
    results = {}
    for name in ("spf", "dkim", "dmarc"):
        values = [v.lower() for v in re.findall(rf"\b{name}\s*=\s*(\w+)", top, re.I)]
        results[name] = "pass" if "pass" in values else (values[0] if values else None)
    if results["spf"] is None:
        received_spf = (message.get("Received-SPF") or "").split()
        if received_spf:
            results["spf"] = received_spf[0].strip(";:").lower()
    return results


def analyze_header(header_text):
    """Analyze raw headers and return the findings as a dictionary."""
    message = Parser().parsestr(header_text.lstrip("\ufeff \t\r\n"), headersonly=True)
    from_header = str(message.get("From", ""))
    from_domain = domain_of(from_header)
    auth = auth_results(message)
    score = 0
    flags = []

    def flag(points, text):
        nonlocal score
        score += points
        flags.append(text)

    if not any(auth.values()):
        flag(NO_AUTH_POINTS, "No SPF, DKIM or DMARC result found, so the sender is unverified")
    else:
        for name, result in auth.items():
            points = AUTH_POINTS[name].get(result, 0)
            if points:
                meaning = AUTH_MEANING.get((name, result), "no usable result")
                flag(points, f"{name.upper()} {result}: {meaning}")

    if from_domain is None:
        flag(NO_AUTH_POINTS, "From address is missing or unreadable")
    else:
        reply_domain = domain_of(message.get("Reply-To"))
        if reply_domain and not related(reply_domain, from_domain):
            flag(REPLY_TO_POINTS, f"Replies go to a different domain: {reply_domain}")

        return_domain = domain_of(message.get("Return-Path"))
        if return_domain and not related(return_domain, from_domain):
            flag(RETURN_PATH_POINTS, f"Return-Path uses a different domain: {return_domain}")

        shown = re.search(r"@([\w.-]+\.\w+)", parseaddr(from_header)[0])
        if shown and not related(shown.group(1).lower(), from_domain):
            flag(DISPLAY_NAME_POINTS,
                 f"Display name shows {shown.group(1)} but the sender is {from_domain}")

        if "xn--" in from_domain:
            flag(PUNYCODE_POINTS, f"From domain uses look-alike capable characters: {from_domain}")

    score = min(score, 100)
    if score >= 70:
        summary = "HIGH RISK: very likely phishing or spoofing"
    elif score >= 40:
        summary = "MEDIUM RISK: suspicious, investigate further"
    elif score >= 10:
        summary = "LOW RISK: minor issues detected"
    else:
        summary = "No header issues detected"

    return {
        "from_domain": from_domain,
        "subject": message.get("Subject"),
        "sending_ips": public_ips(message.get_all("Received", [])),
        **auth,
        "risk_score": score,
        "summary": summary,
        "red_flags": flags,
    }


def format_report(results):
    """Turn the findings into a readable text report."""
    line = "=" * 60
    rows = [
        line, "  EMAIL HEADER ANALYSIS", line,
        f"  From domain : {results['from_domain'] or 'not found'}",
        f"  Subject     : {results['subject'] or 'not found'}",
        f"  Sending IPs : {', '.join(results['sending_ips']) or 'none found'}",
        f"  SPF         : {(results['spf'] or 'not found').upper()}",
        f"  DKIM        : {(results['dkim'] or 'not found').upper()}",
        f"  DMARC       : {(results['dmarc'] or 'not found').upper()}",
        "", f"  Risk score  : {results['risk_score']}/100", f"  Assessment  : {results['summary']}",
    ]
    if results["red_flags"]:
        rows += ["", f"  Red flags ({len(results['red_flags'])})"]
        rows += [f"  [!] {text}" for text in results["red_flags"]]
    rows.append(line)
    return "\n".join(rows)


def read_source(source):
    """Read headers from a path, or from stdin when the source is '-'."""
    data = sys.stdin.buffer.read() if source == "-" else open(source, "rb").read()
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return data.decode(encoding, errors="replace")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Score email headers for spoofing and phishing.")
    parser.add_argument("source", nargs="?", help=".eml or text file, or - for stdin")
    parser.add_argument("--demo", action="store_true", help="analyze a built-in phishing sample")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)

    if args.demo:
        text = DEMO_HEADER
    elif args.source:
        try:
            text = read_source(args.source)
        except OSError as error:
            parser.error(f"cannot read {args.source}: {error.strerror}")
    else:
        parser.print_help()
        return 2

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    results = analyze_header(text)
    print(json.dumps(results, indent=2) if args.json else format_report(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
