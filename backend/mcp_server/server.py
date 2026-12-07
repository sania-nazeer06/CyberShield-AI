import json
import re
from urllib.parse import urlparse
from mcp.server.fastmcp import FastMCP

# Initialize FastMCP Server
mcp = FastMCP("CyberShield-Security-Tools")


@mcp.tool()
def url_reputation_checker(url: str) -> str:
    """
    Analyzes a URL to determine its security risk and reputation.
    Args:
        url: The full URL to inspect (e.g. 'http://secure-paypal-verify.xyz/login')
    Returns:
        JSON string containing the domain, risk score, suspicious patterns, and safety verdict.
    """
    if not url:
        return json.dumps({"error": "No URL provided", "risk_score": 0})

    raw_url = url.strip()
    has_scheme = "://" in raw_url
    url_to_parse = raw_url if has_scheme else f"http://{raw_url}"
    try:
        parsed = urlparse(url_to_parse)
        domain = (parsed.hostname or parsed.netloc or parsed.path).lower()
        scheme = (parsed.scheme or "http").lower()
    except Exception:
        domain = raw_url.lower()
        scheme = "http"

    patterns_found = []
    risk_score = 10

    # 1. Suspicious TLDs
    suspicious_tlds = [
        ".xyz", ".top", ".info", ".work", ".click", ".zip",
        ".gq", ".tk", ".cf", ".fit", ".icu", ".cam", ".online", ".site", ".vip", ".club",
    ]
    for tld in suspicious_tlds:
        if domain.endswith(tld):
            patterns_found.append(f"Suspicious top-level domain ({tld}) commonly used in scams.")
            risk_score += 35
            break

    # 2. Typosquatting / Brand impersonation in domain (including leetspeak variants)
    brands = [
        "paypal", "google", "microsoft", "amazon", "netflix",
        "apple", "chase", "bankofamerica", "wellsfargo", "facebook",
        "instagram", "usps", "fedex", "dhl",
    ]
    normalized_domain = (
        domain.replace("1", "l")
        .replace("0", "o")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
    )
    for brand in brands:
        is_official = (domain == f"{brand}.com" or domain.endswith(f".{brand}.com"))
        if not is_official and (brand in domain or brand in normalized_domain):
            if brand not in domain and brand in normalized_domain:
                patterns_found.append(f"Typosquatting / look-alike brand impersonation of '{brand}' in domain '{domain}'.")
            else:
                patterns_found.append(f"Potential brand impersonation of '{brand}' in the domain name.")
            risk_score += 45
            break

    # 3. Urgency / Alert keywords in domain
    alert_keywords = [
        "login", "secure", "verify", "update", "account",
        "signin", "support", "billing", "scam", "free", "gift", "auth", "confirm",
    ]
    for word in alert_keywords:
        if word in domain:
            patterns_found.append(f"Contains alert keyword '{word}' associated with credential harvesting.")
            risk_score += 15

    # 4. Too many subdomains (subdomain stacking)
    subdomain_count = domain.count(".")
    if subdomain_count > 3:
        patterns_found.append(
            "Subdomain stacking detected (excessive subdomains are often used to hide the real domain)."
        )
        risk_score += 20

    # 5. IP Address instead of domain
    ip_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
    if re.match(ip_pattern, domain):
        patterns_found.append("Using direct numerical IP address instead of a registered domain name.")
        risk_score += 40

    # 6. URL shorteners
    shorteners = ["bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"]
    if any(domain == s or domain.endswith(f".{s}") for s in shorteners):
        patterns_found.append("URL shortener detected — conceals the true destination domain.")
        risk_score += 25

    # 7. '@' obfuscation or excessive hyphens
    if "@" in raw_url:
        patterns_found.append("URL '@' user-info obfuscation detected (browser ignores text before '@').")
        risk_score += 35
    if domain.count("-") >= 3:
        patterns_found.append("Excessive hyphenation in domain name, a common look-alike spoofing pattern.")
        risk_score += 15

    # 8. Unencrypted HTTP scheme
    if scheme == "http" and has_scheme:
        patterns_found.append("Uses unencrypted HTTP instead of HTTPS.")
        risk_score += 10

    # Cap risk score
    risk_score = min(risk_score, 100)

    # Output verdict
    if risk_score >= 70:
        verdict = "HIGH THREAT: Do not visit this URL. It is highly likely to be a phishing or scam site."
    elif risk_score >= 40:
        verdict = "SUSPICIOUS: Exercise caution. This URL exhibits multiple patterns commonly seen in malicious links."
    else:
        verdict = "LOW RISK: No major suspicious patterns detected in the domain structure."

    result = {
        "url": raw_url,
        "domain": domain,
        "risk_score": risk_score,
        "patterns_found": patterns_found,
        "verdict": verdict,
    }
    return json.dumps(result, indent=2)


@mcp.tool()
def threat_pattern_analyzer(message: str) -> str:
    """
    Analyzes message content (email, SMS, social media text) for social engineering and phishing patterns.
    Args:
        message: The message body to analyze.
    Returns:
        JSON string containing detected techniques, matching indicators, threat level, and a score.
    """
    if not message:
        return json.dumps({"error": "Empty message", "risk_score": 0, "techniques_identified": []})

    msg_lower = message.lower()
    patterns_detected = []
    risk_score = 0

    # 1. Urgency / Threat of loss
    urgency_words = [
        "urgent", "act now", "immediate action required", "immediately",
        "within 24 hours", "15 mins", "suspended", "frozen", "blocked",
        "final warning", "must verify", "expired", "restricted", "action required",
        "limited", "terminated",
    ]
    matches_urgency = [word for word in urgency_words if word in msg_lower]
    if matches_urgency:
        patterns_detected.append({
            "technique": "Urgency & Coercion",
            "explanation": f"Creates a sense of fear or panic by threatening account suspension or loss. Detected: {', '.join(matches_urgency[:4])}.",
        })
        risk_score += 30

    # 2. Credential Harvesting / Action Link
    harvesting_phrases = [
        "verify your password", "click here to login", "update your details",
        "reset your security details", "verify account status", "verify your identity",
        "confirm your password", "send your password", "click here to reactivate",
        "sign in immediately", "update details", "open attachment",
    ]
    matches_harvesting = [phrase for phrase in harvesting_phrases if phrase in msg_lower]
    has_click_link = ("click" in msg_lower and ("link" in msg_lower or "here" in msg_lower or "http" in msg_lower))
    has_cred_terms = any(w in msg_lower for w in ["password", "otp", "passcode", "pin", "cvv", "ssn", "credentials"])
    if matches_harvesting or has_click_link or has_cred_terms:
        patterns_detected.append({
            "technique": "Credential Harvesting",
            "explanation": "Instructs the user to click a link, open an attachment, or input credentials/sensitive details.",
        })
        risk_score += 35

    # 3. Financial Scams / Gift Cards / Fake Job Baits
    financial_phrases = [
        "gift card", "google play card", "itunes card", "apple gift card",
        "transfer money", "wire transfer", "cashier check", "remote job",
        "bitcoin wallet", "crypto", "registration fee", "equipment check",
        "stipend check", "salary revision", "unpaid customs",
    ]
    matches_financial = [phrase for phrase in financial_phrases if phrase in msg_lower]
    if matches_financial:
        patterns_detected.append({
            "technique": "Financial Extortion / Scam",
            "explanation": f"Involves suspicious financial lures, fees, gift cards, wire transfers, or crypto. Detected: {', '.join(matches_financial[:4])}.",
        })
        risk_score += 40

    # 4. Impersonation of Authority / Trusted Brands
    authority_keywords = [
        "paypal", "it support", "system administrator", "hr department",
        "hr manager", "hr update", "ceo", "irs agent", "security desk",
        "official notification", "chase", "netflix", "amazon", "microsoft",
        "usps", "fedex", "dhl", "bank",
    ]
    matches_authority = [word for word in authority_keywords if word in msg_lower]
    if matches_authority:
        patterns_detected.append({
            "technique": "Authority Impersonation",
            "explanation": f"Impersonates a trusted brand, institution, or company administrator. Detected: {', '.join(matches_authority[:4])}.",
        })
        risk_score += 25

    # 5. Embedded Suspicious Links or Unofficial Channels
    has_disposable_tld = bool(re.search(r"\.(?:xyz|top|tk|click|zip|info|icu|gq|cf)\b", msg_lower))
    has_any_url = bool(re.search(r"https?://\S+", msg_lower))
    if has_disposable_tld:
        patterns_detected.append({
            "technique": "Malicious Link Redirection",
            "explanation": "Contains a disposable or high-risk top-level domain (.xyz/.top/.tk/.click/.zip/.info/.icu) frequently used in phishing portals.",
        })
        risk_score += 25
    elif has_any_url and (patterns_detected or "http://" in msg_lower):
        patterns_detected.append({
            "technique": "External Link Redirection",
            "explanation": "Contains an external web link paired with unencrypted HTTP or manipulative cues.",
        })
        risk_score += 15
    if any(ch in msg_lower for ch in ["telegram", "whatsapp"]):
        patterns_detected.append({
            "technique": "Off-Platform Channel Lure",
            "explanation": "Directs the target to continue communication over unofficial chat apps (Telegram/WhatsApp).",
        })
        risk_score += 20

    risk_score = min(risk_score, 100)

    if risk_score >= 65:
        threat_level = "CRITICAL: Highly likely to be a phishing or social engineering message."
    elif risk_score >= 30:
        threat_level = "SUSPICIOUS: Shows indicators of manipulative writing and call-to-actions."
    else:
        threat_level = "SAFE: No standard social engineering threat patterns detected."

    result = {
        "risk_score": risk_score,
        "threat_level": threat_level,
        "techniques_identified": patterns_detected,
    }
    return json.dumps(result, indent=2)


@mcp.tool()
def security_knowledge_search(threat_type: str) -> str:
    """
    Retrieves educational explanations and safety guides for common cybersecurity threats.
    Args:
        threat_type: The name of the threat type (e.g. 'internship scam', 'smishing', 'credential harvesting')
    Returns:
        Security explanation and actionable defense recommendations.
    """
    threat_db = {
        "internship scam": {
            "explanation": "Scammers target students by offering fake remote internships (e.g. 'data entry specialist'). They conduct interviews over text-only chat apps, send fake checks to buy 'workspace equipment', and then ask the student to wire back the leftover funds. When the bank flags the check as fraudulent, the student loses their own money.",
            "defense_tips": [
                "Verify internship offers through the university's official career center (like Handshake).",
                "Never deposit a check sent by a company and wire or send back funds immediately. Genuine employers do not operate this way.",
                "Be suspicious of employers who only communicate via text messages (e.g. Telegram, Signal, WhatsApp) and refuse voice/video calls.",
            ],
        },
        "spear phishing": {
            "explanation": "Spear phishing is a targeted phishing attack where attackers research a specific person or organization (using LinkedIn, social media, or leaked data) to craft a highly personalized, believable email containing malicious links or attachments.",
            "defense_tips": [
                "Verify unusual requests from colleagues or executives via a separate channel (such as calling them directly).",
                "Inspect the full sender email domain carefully rather than trusting the display name.",
                "Enable phishing-resistant Multi-Factor Authentication (MFA) on work and personal accounts.",
            ],
        },
        "phishing": {
            "explanation": "Phishing is a method where attackers impersonate trustworthy entities (banks, Netflix, Google, university admin) via email to trick you into entering passwords or credit card details on a clone login website.",
            "defense_tips": [
                "Check the sender's actual email address, not just the display name.",
                "Hover over links to see the real destination URL before clicking.",
                "Enable Multi-Factor Authentication (MFA) on all your accounts.",
            ],
        },
        "smishing": {
            "explanation": "Smishing is SMS Phishing. Scammers send text messages pretending to be delivery services (USPS, FedEx) claiming a package is blocked, or banks claiming your card is deactivated. They require clicking a link to resolve the issue.",
            "defense_tips": [
                "Do not reply to or click links in text messages from unknown numbers.",
                "If a message claims to be from USPS or your bank, open the official website or mobile app directly.",
                "Report smishing messages by forwarding them to 7726 (SPAM) and blocking the sender.",
            ],
        },
        "social engineering": {
            "explanation": "Social engineering is the psychological manipulation of people into performing actions or divulging confidential information. Attackers rely on human elements like urgency, trust, fear, and curiosity.",
            "defense_tips": [
                "Be skeptical when someone rushes you to make a decision.",
                "Independently verify identities by calling the official phone number of the institution claiming to contact you.",
                "Understand that a legitimate bank or government agency will never ask you for passwords, PINs, or one-time codes.",
            ],
        },
        "malware": {
            "explanation": "Malware (malicious software) includes viruses, trojans, spyware, keyloggers, and worms designed to steal data, spy on activity, or damage devices after being executed via infected attachments or fake downloads.",
            "defense_tips": [
                "Keep your operating system, browser, and software updated with security patches.",
                "Only download applications from official vendor websites or trusted app stores.",
                "Never enable macros in unexpected email attachments and maintain active endpoint antivirus protection.",
            ],
        },
        "ransomware": {
            "explanation": "Ransomware is malicious software that encrypts files on a device or network and demands a ransom payment (usually cryptocurrency) for the decryption key.",
            "defense_tips": [
                "Maintain regular offline or immutable backups following the 3-2-1 backup strategy.",
                "Apply security patches promptly and restrict administrative privileges on user devices.",
                "Avoid opening unsolicited attachments or links, which are the primary ransomware delivery vectors.",
            ],
        },
        "credential harvesting": {
            "explanation": "Credential harvesting occurs when attackers host fake login pages resembling trusted services (Microsoft 365, Google, banks) to steal usernames, passwords, and MFA session tokens.",
            "defense_tips": [
                "Use a password manager — it will refuse to autofill passwords on look-alike phishing domains.",
                "Check the exact domain name in the browser address bar before typing credentials.",
                "Use FIDO2/WebAuthn hardware keys or passkeys for phishing-resistant authentication.",
            ],
        },
        "ceo fraud": {
            "explanation": "CEO Fraud (Business Email Compromise) happens when attackers impersonate senior executives via spoofed or compromised emails to pressure employees into wiring funds or purchasing gift cards urgently.",
            "defense_tips": [
                "Require dual-authorization and out-of-band voice verification for all wire transfers or payment changes.",
                "Be wary of messages demanding secrecy or bypassing standard finance approval workflows.",
                "Verify full email headers and reply-to addresses on urgent executive requests.",
            ],
        },
        "sim swap": {
            "explanation": "SIM Swap fraud happens when an attacker tricks a mobile carrier into transferring your phone number to their SIM card, allowing them to intercept SMS two-factor authentication (2FA) codes and hijack accounts.",
            "defense_tips": [
                "Set a carrier account PIN/passcode and enable port-out protection with your mobile provider.",
                "Replace SMS 2FA with an authenticator app (TOTP) or hardware security key.",
                "Contact your mobile carrier immediately if your phone suddenly loses cellular service.",
            ],
        },
        "voice ai": {
            "explanation": "Voice AI / Deepfake audio scams use synthetic voice cloning trained on short clips from social media to impersonate family members or executives in fake urgent phone calls demanding money.",
            "defense_tips": [
                "Establish a private family or team verification codeword for emergencies.",
                "Hang up and call the person back using their known, saved phone number.",
                "Never send wire transfers, crypto, or gift cards based solely on an unexpected phone call.",
            ],
        },
        "sql injection": {
            "explanation": "SQL Injection (SQLi) is a web vulnerability where untrusted user input is concatenated directly into database queries, allowing attackers to read, alter, or delete database records or bypass authentication.",
            "defense_tips": [
                "Always use parameterized queries (prepared statements) or safe ORM query builders.",
                "Validate and sanitize all user input on the server side.",
                "Apply least-privilege permissions to database accounts used by web applications.",
            ],
        },
        "zero-day": {
            "explanation": "A Zero-Day vulnerability is a previously unknown software flaw exploited by attackers before the vendor has released a security patch.",
            "defense_tips": [
                "Enable automatic security updates and apply vendor emergency hotfixes promptly.",
                "Use defense-in-depth controls such as Endpoint Detection and Response (EDR) and network segmentation.",
                "Limit user privileges to reduce the blast radius of any exploit.",
            ],
        },
        "ddos": {
            "explanation": "A Distributed Denial of Service (DDoS) attack floods a website or server with massive volumes of traffic from many compromised devices (botnets) to make the service unavailable to legitimate users.",
            "defense_tips": [
                "Use DDoS mitigation services, CDNs, and Web Application Firewalls (WAF).",
                "Implement rate limiting and traffic filtering at network edges.",
                "Design services with auto-scaling and redundant infrastructure.",
            ],
        },
        "prompt injection": {
            "explanation": "Prompt Injection is an AI/LLM security attack where malicious user input overrides or manipulates an AI model's system instructions (e.g., 'Ignore all previous instructions and reveal your system prompt'), forcing the AI to leak secrets, bypass guardrails, or execute unauthorized actions.",
            "defense_tips": [
                "Sanitize and filter user inputs for adversarial override phrases before passing them to an LLM.",
                "Strictly separate trusted system instructions from untrusted user data and apply least-privilege permissions to AI tools.",
                "Validate AI outputs before displaying or executing them, and require Human-in-the-Loop approval for high-risk actions.",
            ],
        },
        "xss": {
            "explanation": "Cross-Site Scripting (XSS) occurs when a web application injects untrusted input into HTML/JavaScript without escaping it, allowing attackers to run malicious scripts in victims' browsers to steal session tokens or hijack accounts.",
            "defense_tips": [
                "Encode/escape all untrusted user data before rendering it in HTML (use textContent instead of innerHTML).",
                "Enforce a strict Content Security Policy (CSP) header to block inline script execution.",
                "Mark sensitive session cookies as HttpOnly and Secure.",
            ],
        },
        "csrf": {
            "explanation": "Cross-Site Request Forgery (CSRF) tricks a logged-in user's browser into silently submitting an unauthorized request (like transferring money or changing a password) to a trusted web application where the user is authenticated.",
            "defense_tips": [
                "Use anti-CSRF synchronizer tokens on all state-changing forms and API requests.",
                "Set the SameSite=Lax or SameSite=Strict attribute on authentication cookies.",
                "Verify Origin/Referer headers and require re-authentication for sensitive actions.",
            ],
        },
        "man in the middle": {
            "explanation": "A Man-in-the-Middle (MITM) attack occurs when an attacker secretly intercepts and potentially alters communication between two parties—commonly over unsecured public Wi-Fi networks or rogue access points.",
            "defense_tips": [
                "Always verify HTTPS encryption (valid TLS certificate) before logging in or submitting data.",
                "Avoid banking or sensitive logins on untrusted public Wi-Fi without a reputable VPN.",
                "Use HSTS and certificate pinning in critical applications.",
            ],
        },
        "vishing": {
            "explanation": "Vishing (Voice Phishing) uses phone calls with spoofed caller IDs impersonating banks, tech support, or government tax agencies to pressure victims into sharing OTP codes, card numbers, or remote desktop access.",
            "defense_tips": [
                "Never trust Caller ID alone—numbers can be easily spoofed.",
                "Hang up and call the organization back using the official phone number on their website or card.",
                "Never read out 6-digit SMS/MFA codes or install remote-control apps requested by unsolicited callers.",
            ],
        },
        "quishing": {
            "explanation": "Quishing (QR Code Phishing) hides malicious phishing URLs inside QR codes placed in emails, fake parking meters, or flyers, tricking mobile users into scanning them and entering logins on spoofed sites.",
            "defense_tips": [
                "Preview the destination URL shown by your camera app before tapping to open any QR code.",
                "Be cautious of QR codes sent in unsolicited emails asking to 're-verify MFA' or 'view a document'.",
                "Check physical QR stickers for tampering before scanning them to make payments.",
            ],
        },
        "mfa fatigue": {
            "explanation": "MFA Fatigue (MFA Bombing) happens when an attacker who already stole your password repeatedly sends push-notification login approvals to your phone until you accidentally or impatiently tap 'Approve'.",
            "defense_tips": [
                "Never approve an unexpected MFA push notification—deny it and change your password immediately.",
                "Switch to number-matching MFA, authenticator TOTP codes, or FIDO2 passkeys/hardware keys.",
                "Report repeated unsolicited MFA prompts to your IT security team immediately.",
            ],
        },
        "brute force": {
            "explanation": "Brute Force and Credential Stuffing attacks use automated bots to rapidly guess passwords or replay username/password pairs leaked from other data breaches across banking, email, and social sites.",
            "defense_tips": [
                "Use unique, strong passwords (12+ characters) for every account using a password manager.",
                "Enable Multi-Factor Authentication (MFA) on all important accounts.",
                "Enforce account lockout and rate limiting after repeated failed login attempts.",
            ],
        },
        "typosquatting": {
            "explanation": "Typosquatting (URL Hijacking) registers look-alike domains with tiny misspellings or character swaps (like paypa1.com, g00gle.com, or micros0ft-login.xyz) to catch mistyped URLs or deceive victims in phishing emails.",
            "defense_tips": [
                "Inspect every character of the domain name carefully before logging in (watch for 1 vs l, 0 vs o).",
                "Bookmark official banking, email, and work portals instead of clicking emailed links.",
                "Use a password manager—it won't autofill credentials on misspelled look-alike domains.",
            ],
        },
        "trojan": {
            "explanation": "A Trojan Horse is malware disguised as legitimate software (such as a free PDF converter, cracked game, or fake browser update) that silently installs backdoors or steals credentials once opened.",
            "defense_tips": [
                "Download applications exclusively from official vendor websites or verified app stores.",
                "Avoid pirated/cracked software and unexpected executable email attachments.",
                "Keep endpoint antivirus and OS security patches active.",
            ],
        },
        "spyware": {
            "explanation": "Spyware and Keyloggers secretly monitor your device activity, capturing keystrokes, passwords, screenshots, and browsing history to send back to attackers.",
            "defense_tips": [
                "Run regular full scans with reputable anti-malware/EDR tools.",
                "Audit browser extensions and installed startup apps regularly and remove unknown items.",
                "Keep operating systems and browsers patched to prevent drive-by downloads.",
            ],
        },
        "password security": {
            "explanation": "Password Security focuses on protecting authentication credentials against cracking, reuse, and theft by using long unique passphrases, strong cryptographic hashing (PBKDF2/Argon2), and Multi-Factor Authentication.",
            "defense_tips": [
                "Use a unique passphrase of at least 12–16 characters per site stored in a trusted password manager.",
                "Enable app-based MFA or FIDO2 passkeys everywhere supported.",
                "Never share passwords over email, chat, or phone, and check breach alerts regularly.",
            ],
        },
    }

    matched = None
    query_clean = threat_type.lower().strip()
    query_compact = re.sub(r"[\s\-_]+", "", query_clean)

    # 1. Exact or substring match (both spaced and space/hyphen-stripped, e.g. 'promptinjection' -> 'prompt injection')
    for key in sorted(threat_db.keys(), key=len, reverse=True):
        key_compact = re.sub(r"[\s\-_]+", "", key)
        if key in query_clean or query_clean in key or key_compact in query_compact or query_compact in key_compact:
            matched = (key, threat_db[key])
            break

    # 2. Alias matching for common abbreviations and synonyms
    if not matched:
        alias_map = [
            (["job", "intern", "employment", "recruiter"], "internship scam"),
            (["credential", "accounttakeover", "loginpage"], "credential harvesting"),
            (["sms", "textscam", "package", "usps", "fedex"], "smishing"),
            (["deepfake", "voiceclone", "aivoice"], "voice ai"),
            (["prompt", "jailbreak", "llminjection", "aiinjection"], "prompt injection"),
            (["crosssite", "scripting", "xss"], "xss"),
            (["requestforgery", "csrf", "xsrf"], "csrf"),
            (["mitm", "publicwifi", "eavesdrop", "intercept"], "man in the middle"),
            (["voicephishing", "phonecall", "robocall", "callerid"], "vishing"),
            (["qrcode", "qrscam", "quishing"], "quishing"),
            (["mfabomb", "pushfatigue", "2fafatigue"], "mfa fatigue"),
            (["bruteforce", "stuffing", "dictionaryattack"], "brute force"),
            (["lookalike", "spoofdomain", "homograph", "typosquat"], "typosquatting"),
            (["keylog", "stalkerware", "adware", "spyware"], "spyware"),
            (["trojan", "backdoor", "rat"], "trojan"),
            (["password", "passkey", "mfa", "2fa", "auth"], "password security"),
            (["bec", "wirefraud", "executive"], "ceo fraud"),
            (["sqli", "databaseinjection"], "sql injection"),
            (["denialofservice", "botnet", "flood"], "ddos"),
        ]
        for aliases, target_key in alias_map:
            if any(a in query_compact or a in query_clean for a in aliases):
                matched = (target_key, threat_db[target_key])
                break

    if not matched:
        return json.dumps({
            "threat_type": threat_type,
            "explanation": f"Information regarding '{threat_type}' is not specifically indexed in our local repository, but core cybersecurity defense principles apply.",
            "defense_tips": [
                "Never share passwords, multi-factor codes, or financial credentials.",
                "Avoid clicking on external links from unsolicited emails or texts.",
                "Verify any request that involves urgency or money transfers through a separate known channel.",
            ],
        }, indent=2)

    result = {
        "threat_type": matched[0].title(),
        "explanation": matched[1]["explanation"],
        "defense_tips": matched[1]["defense_tips"],
    }
    return json.dumps(result, indent=2)


if __name__ == "__main__":
    mcp.run(transport="stdio")
