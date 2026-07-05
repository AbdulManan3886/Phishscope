print("LOADED ANALYSER VERSION: CORPORATE_PHISHING_V2")

import re
from urllib.parse import urlparse

import tldextract
from bs4 import BeautifulSoup


# Use the packaged suffix list so tldextract does not need internet access.
tld_extract = tldextract.TLDExtract(suffix_list_urls=None)


BRANDS = {
    "paypal": ["paypal.com"],
    "mastercard": ["mastercard.com"],
    "visa": ["visa.com"],
    "microsoft": ["microsoft.com", "office.com", "outlook.com", "live.com"],
    "google": ["google.com", "gmail.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.co.uk"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "linkedin": ["linkedin.com"],
    "dhl": ["dhl.com"],
    "royal mail": ["royalmail.com"],
    "hmrc": ["gov.uk"],
    "github": ["github.com"],
    "dropbox": ["dropbox.com"],
}


URGENCY_PHRASES = [
    "urgent",
    "action required",
    "immediately",
    "act now",
    "final warning",
    "last chance",
    "limited time",
    "within 24 hours",
    "deadline",
    "verify now",
    "do not ignore",
    "prompt attention",
    "account will be closed",
    "account will be suspended",
    "failure to respond",
    "account closure",
    "temporary network access restrictions",
    "avoid temporary network access restrictions",
]


CREDENTIAL_PHRASES = [
    "password",
    "login",
    "log in",
    "sign in",
    "sso",
    "sso credentials",
    "single sign-on",
    "authenticate",
    "authenticate using",
    "verify your account",
    "confirm your identity",
    "security code",
    "one-time code",
    "otp",
    "bank details",
    "credit card",
    "debit card",
    "personal information",
    "update your payment",
]


CORPORATE_LURE_PHRASES = [
    "compliance attestation",
    "annual compliance",
    "global compliance",
    "ethics team",
    "data privacy",
    "merchant security policy",
    "regulatory updates",
    "business unit",
    "secure corporate gateway",
    "compliance portal",
    "review and sign",
    "acknowledge and sign",
    "mandatory",
    "employee",
    "corporate portal",
]


MONEY_PHRASES = [
    "invoice",
    "payment required",
    "wire transfer",
    "gift card",
    "bitcoin",
    "crypto",
    "refund",
    "prize",
    "lottery",
    "claim your reward",
]


ATTACHMENT_PHRASES = [
    "attachment",
    "attached file",
    ".exe",
    ".zip",
    ".rar",
    ".scr",
    ".bat",
    ".js",
    ".vbs",
    "enable macros",
    "enable content",
]


GENERIC_GREETINGS = [
    "dear customer",
    "dear user",
    "dear valued customer",
    "hello customer",
    "dear colleague",
]


SUSPICIOUS_TLDS = [
    "xyz",
    "top",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "ru",
    "cn",
]


URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
]


def add_finding(findings, title, detail, points):
    findings.append({
        "title": title,
        "detail": detail,
        "points": points
    })


def extract_urls_from_text(text):
    return re.findall(r"https?://[^\s\"'<>()]+|www\.[^\s\"'<>()]+", text)


def extract_html_links(text):
    soup = BeautifulSoup(text, "html.parser")
    links = []

    for tag in soup.find_all("a"):
        href = tag.get("href", "").strip()
        label = tag.get_text(" ", strip=True)

        if href:
            links.append({
                "href": href,
                "label": label
            })

    return links


def clean_url(url):
    url = url.strip().rstrip(".,);]}")

    if url.startswith("www."):
        url = "http://" + url

    return url


def get_hostname(url):
    url = clean_url(url)

    try:
        parsed = urlparse(url)
        return parsed.netloc.lower().replace("www.", "")
    except Exception:
        return ""


def get_registered_domain(hostname):
    if not hostname:
        return ""

    extracted = tld_extract(hostname)

    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}".lower()

    return hostname.lower()


def get_suffix(hostname):
    extracted = tld_extract(hostname)
    return extracted.suffix.lower()


def extract_email_addresses(text):
    return re.findall(r"[\w\.-]+@[\w\.-]+\.\w+", text)


def get_header_value(text, header_name):
    pattern = rf"^{header_name}:\s*(.+)$"
    match = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)

    if match:
        return match.group(1).strip()

    return ""


def get_sender_domain(text):
    from_value = get_header_value(text, "from")

    if not from_value:
        return ""

    emails = extract_email_addresses(from_value)

    if not emails:
        return ""

    domain = emails[0].split("@")[-1]
    return get_registered_domain(domain)


def check_sender_reply_to_mismatch(text, findings):
    score = 0

    from_value = get_header_value(text, "from")
    reply_to_value = get_header_value(text, "reply-to")

    if not from_value or not reply_to_value:
        return score

    from_emails = extract_email_addresses(from_value)
    reply_emails = extract_email_addresses(reply_to_value)

    if not from_emails or not reply_emails:
        return score

    from_domain = get_registered_domain(from_emails[0].split("@")[-1])
    reply_domain = get_registered_domain(reply_emails[0].split("@")[-1])

    if from_domain and reply_domain and from_domain != reply_domain:
        points = 20
        score += points

        add_finding(
            findings,
            "Sender and Reply-To mismatch",
            f"The email appears to come from {from_domain}, but replies go to {reply_domain}.",
            points
        )

    return score


def check_sender_brand_impersonation(text, findings):
    score = 0
    lower_text = text.lower()

    from_value = get_header_value(text, "from")
    sender_domain = get_sender_domain(text)

    if not sender_domain:
        return score

    for brand, official_domains in BRANDS.items():
        brand_in_sender_name = brand in from_value.lower()
        brand_in_sender_domain = brand in sender_domain
        brand_in_email_body = brand in lower_text

        if not (brand_in_sender_name or brand_in_sender_domain or brand_in_email_body):
            continue

        if sender_domain not in official_domains:
            if brand_in_sender_domain:
                points = 35
                detail = (
                    f"The sender domain is {sender_domain}. It contains the brand name "
                    f"'{brand}', but it is not an official domain such as {', '.join(official_domains)}."
                )
            else:
                points = 25
                detail = (
                    f"The email claims to be related to {brand.title()}, but the sender domain "
                    f"is {sender_domain}, not an expected official domain."
                )

            score += points

            add_finding(
                findings,
                "Possible sender domain impersonation",
                detail,
                points
            )

            break

    return score


def check_html_link_mismatch(html_links, findings):
    score = 0

    for link in html_links:
        href = link["href"]
        label = link["label"]

        if not label:
            continue

        actual_domain = get_registered_domain(get_hostname(href))
        label_lower = label.lower()

        # Case 1: visible text is a URL but actual href is different.
        if "http" in label_lower or "www." in label_lower:
            shown_domain = get_registered_domain(get_hostname(label))

            if shown_domain and actual_domain and shown_domain != actual_domain:
                points = 25
                score += points

                add_finding(
                    findings,
                    "Mismatched link text",
                    f"The visible link shows {shown_domain}, but the real destination is {actual_domain}.",
                    points
                )

        # Case 2: visible text mentions a known brand but href does not use official brand domain.
        for brand, official_domains in BRANDS.items():
            if brand in label_lower and actual_domain and actual_domain not in official_domains:
                points = 25
                score += points

                add_finding(
                    findings,
                    "Hidden brand-link mismatch",
                    f"The link text mentions {brand.title()}, but the real destination is {actual_domain}.",
                    points
                )

                break

    return score


def check_brand_impersonation(text, urls, findings):
    score = 0
    lower_text = text.lower()

    domains = []
    sender_domain = get_sender_domain(text)

    if sender_domain:
        domains.append(sender_domain)

    for url in urls:
        hostname = get_hostname(url)
        registered = get_registered_domain(hostname)

        if registered:
            domains.append(registered)

    domains = list(dict.fromkeys(domains))

    for brand, official_domains in BRANDS.items():
        if brand not in lower_text:
            continue

        if not domains:
            continue

        uses_official_domain = any(domain in official_domains for domain in domains)

        if not uses_official_domain:
            points = 25
            score += points

            add_finding(
                findings,
                "Possible brand impersonation",
                f"The email mentions {brand.title()}, but the domains found are not the expected official domains.",
                points
            )

            break

    return score


def check_urls(urls, findings):
    score = 0
    seen_domains = set()
    url_details = []

    for url in urls:
        hostname = get_hostname(url)
        registered_domain = get_registered_domain(hostname)
        suffix = get_suffix(hostname)

        if registered_domain:
            seen_domains.add(registered_domain)

        url_details.append({
            "url": url,
            "domain": registered_domain or hostname
        })

        if not hostname:
            continue

        if any(shortener in hostname for shortener in URL_SHORTENERS):
            points = 20
            score += points

            add_finding(
                findings,
                "Shortened URL detected",
                f"The link uses a URL shortener: {hostname}. Short links can hide the real destination.",
                points
            )

        if suffix in SUSPICIOUS_TLDS:
            points = 15
            score += points

            add_finding(
                findings,
                "Suspicious domain ending",
                f"The domain {hostname} uses .{suffix}, which is often abused in phishing campaigns.",
                points
            )

        if re.search(r"\d+\.\d+\.\d+\.\d+", hostname):
            points = 20
            score += points

            add_finding(
                findings,
                "IP address used as link",
                f"The link uses an IP address instead of a normal domain: {hostname}.",
                points
            )

        if "@" in url:
            points = 20
            score += points

            add_finding(
                findings,
                "Suspicious @ symbol in URL",
                "The URL contains '@', which can be used to hide the real destination.",
                points
            )

        risky_words = ["login", "verify", "secure", "account", "update", "confirm", "portal"]

        if any(word in hostname for word in risky_words):
            points = 10
            score += points

            add_finding(
                findings,
                "Login/security-themed domain",
                f"The domain {hostname} uses words like login, verify, secure, account, or portal.",
                points
            )

    if urls:
        points = 5
        score += points

        add_finding(
            findings,
            "Links found",
            f"The email contains {len(urls)} link(s). Links in unexpected emails should be checked carefully.",
            points
        )

    return score, sorted(seen_domains), url_details


def check_hidden_link_risk_without_visible_url(text, urls, findings):
    """
    If a pasted email says 'click the portal' or 'access the gateway'
    but no actual URL is visible, we warn the user.

    This matters because hidden links are often lost when users paste emails as plain text.
    """
    lower_text = text.lower()

    if urls:
        return 0

    portal_words = [
        "click",
        "portal",
        "secure corporate gateway",
        "access the secure",
        "follow the steps",
        "authenticate using",
        "acknowledge and sign",
    ]

    if any(word in lower_text for word in portal_words):
        points = 10

        add_finding(
            findings,
            "Possible hidden link not visible in pasted text",
            "The email asks the user to access a portal or click something, but no URL is visible in the pasted text. In real phishing emails, the dangerous link may be hidden behind button text.",
            points
        )

        return points

    return 0


def check_corporate_lure(text, findings):
    score = 0
    lower_text = text.lower()

    corporate_hits = [phrase for phrase in CORPORATE_LURE_PHRASES if phrase in lower_text]
    credential_hits = [phrase for phrase in CREDENTIAL_PHRASES if phrase in lower_text]
    urgency_hits = [phrase for phrase in URGENCY_PHRASES if phrase in lower_text]

    if corporate_hits and credential_hits:
        points = 25
        score += points

        add_finding(
            findings,
            "Corporate credential phishing pattern",
            "The email combines corporate/compliance language with authentication or SSO credential requests.",
            points
        )

    elif corporate_hits and urgency_hits:
        points = 15
        score += points

        add_finding(
            findings,
            "Corporate urgency pattern",
            "The email uses workplace compliance language together with urgency or consequences.",
            points
        )

    elif len(corporate_hits) >= 2:
        points = 10
        score += points

        add_finding(
            findings,
            "Corporate process lure",
            "The email uses workplace process language such as compliance, attestation, policy review, or business unit requirements.",
            points
        )

    return score


def analyse_email(email_text):
    original_text = email_text.strip()
    lower_text = original_text.lower()

    findings = []
    score = 0

    if not original_text:
        return {
            "risk_score": 0,
            "verdict": "safe",
            "red_flags": [],
            "findings": [],
            "domains_found": [],
            "urls_found": [],
            "explanation": "No email text was provided, so there was nothing to analyse."
        }

    text_urls = extract_urls_from_text(original_text)
    html_links = extract_html_links(original_text)

    href_urls = [link["href"] for link in html_links]
    all_urls = list(dict.fromkeys(text_urls + href_urls))

    sender_domain = get_sender_domain(original_text)

    if any(phrase in lower_text for phrase in URGENCY_PHRASES):
        points = 20
        score += points

        add_finding(
            findings,
            "Urgency or pressure language",
            "The email uses pressure tactics such as action required, deadlines, prompt attention, or restrictions.",
            points
        )

    if any(phrase in lower_text for phrase in CREDENTIAL_PHRASES):
        points = 30
        score += points

        add_finding(
            findings,
            "Credential or personal information request",
            "The email appears to ask for login, SSO, authentication, passwords, payment data, or personal information.",
            points
        )

    if any(phrase in lower_text for phrase in MONEY_PHRASES):
        points = 15
        score += points

        add_finding(
            findings,
            "Financial language",
            "The email mentions payment, invoice, reward, refund, or other money-related language.",
            points
        )

    if any(greeting in lower_text for greeting in GENERIC_GREETINGS):
        points = 8
        score += points

        add_finding(
            findings,
            "Generic or broad greeting",
            "The email uses a broad greeting instead of a specific recipient name.",
            points
        )

    if any(phrase in lower_text for phrase in ATTACHMENT_PHRASES):
        points = 15
        score += points

        add_finding(
            findings,
            "Risky attachment language",
            "The email mentions attachments, macros, or risky file types.",
            points
        )

    if any(word in lower_text for word in ["suspended", "closed", "terminated", "locked", "legal action", "restrictions"]):
        points = 15
        score += points

        add_finding(
            findings,
            "Threats or consequences",
            "The email threatens suspension, closure, restrictions, locking, or other consequences.",
            points
        )

    url_score, domains_found, urls_found = check_urls(all_urls, findings)
    score += url_score

    score += check_sender_reply_to_mismatch(original_text, findings)
    score += check_sender_brand_impersonation(original_text, findings)
    score += check_html_link_mismatch(html_links, findings)
    score += check_brand_impersonation(original_text, all_urls, findings)
    score += check_hidden_link_risk_without_visible_url(original_text, all_urls, findings)
    score += check_corporate_lure(original_text, findings)

    if sender_domain and sender_domain not in domains_found:
        domains_found.append(sender_domain)
        domains_found = sorted(domains_found)

    score = min(score, 100)

    if score >= 70:
        verdict = "phishing"
        explanation = (
            "This email shows several strong phishing indicators, including brand impersonation, credential-related wording, "
            "urgency, or suspicious domain patterns. Do not click links or enter credentials unless the request is verified through an official channel."
        )
    elif score >= 35:
        verdict = "suspicious"
        explanation = (
            "This email contains warning signs commonly seen in phishing attempts. Verify the sender domain, links, and request before taking any action."
        )
    else:
        verdict = "safe"
        explanation = (
            "This email does not show strong phishing indicators based on the current checks. Still be careful with unexpected requests, links, and attachments."
        )

    red_flags = [finding["title"] for finding in findings]

    return {
        "risk_score": score,
        "verdict": verdict,
        "red_flags": red_flags,
        "findings": findings,
        "domains_found": domains_found,
        "urls_found": urls_found,
        "explanation": explanation
    }