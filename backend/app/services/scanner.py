import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

from app.ml.features import parse_url, safe_url, url_features
from app.ml.inference import predict
from app.services.reputation import lookup


def indicator(code: str, description: str, weight: int) -> dict:
    return {
        "type": code,
        "description": description,
        "weight": weight,
        "severity": "high" if weight >= 25 else "medium" if weight >= 15 else "low",
        "source": "heuristic",
    }


def classification(score: int) -> str:
    return (
        "LIKELY PHISHING"
        if score >= 80
        else "HIGH RISK"
        if score >= 60
        else "SUSPICIOUS"
        if score >= 30
        else "LOW RISK"
    )


def assemble(indicators: list[dict], model: dict, **extra) -> dict:
    if model.get("warning"):
        indicators.append(
            {
                "type": "ml_hostname_warning",
                "description": "Hostname pattern score exceeds the validated model warning threshold.",
                "weight": 0,
                "severity": "high",
                "source": "ml",
            }
        )
    heuristic = min(100, sum(item["weight"] for item in indicators))
    verdict = classification(heuristic)
    if any(item["source"] == "local_feed" for item in indicators):
        verdict = "LIKELY PHISHING"
    elif any(item["source"] == "ml" for item in indicators) and heuristic < 60:
        verdict = "HIGH RISK"
    elif heuristic < 30:
        verdict = "INCONCLUSIVE"
    has_ml = model["probability"] is not None or any(item["source"] == "ml" for item in indicators)
    mode = "heuristic+ml" if has_ml else "heuristic-only"
    if extra.get("reputation", {}).get("status") == "current" or any(
        item["source"] == "local_feed" for item in indicators
    ):
        mode = "heuristic+ml+reputation" if has_ml else "heuristic+reputation"
    # The score remains a transparent heuristic score, never a claimed probability.
    return {
        "risk_score": heuristic,
        "classification": verdict,
        "prediction_probability": model["probability"],
        "model_version": model["version"],
        "model_threshold": model.get("threshold"),
        "analysis_mode": mode,
        "indicators": indicators,
        "explanation": "The rule score sums lexical indicators. A current exact feed match raises the warning to LIKELY PHISHING. An approved hostname model can raise a HIGH RISK warning at its validated threshold. Weak evidence remains inconclusive.",
        "recommendations": [
            "Verify the sender or destination through a known, independent channel.",
            "Do not enter passwords or payment details from unsolicited links.",
            "Report suspicious messages to your security team.",
        ],
        "limitations": [
            "Low risk does not guarantee safety. HTTPS is not proof of legitimacy.",
            "Submitted URLs were not visited. Reputation uses a locally cached exact-URL feed; new threats and URL variants can be missed.",
            model["limitation"],
        ],
        **extra,
    }


def scan_url(value: str) -> dict:
    f = url_features(value)
    _, host = parse_url(value)
    tracking_service = any(
        host == domain or host.endswith("." + domain)
        for domain in ("2no.co", "iplogger.org", "iplogger.com", "yip.su")
    )
    rules = [
        (
            tracking_service,
            "ip_tracking_service",
            "Known IP-logging service. Opening this link may expose your IP address and device information. Its final destination has not been inspected.",
            60,
        ),
        (
            f["userinfo"],
            "url_credentials",
            "URL contains user information before the actual hostname.",
            30,
        ),
        (f["ip_host"], "ip_hostname", "An IP address replaces a recognizable domain.", 20),
        (
            f["brand_impersonation"],
            "brand_impersonation",
            "A known brand appears outside its expected registered domain.",
            30,
        ),
        (
            f["punycode"],
            "internationalized_domain",
            "Internationalized hostname needs visual verification.",
            15,
        ),
        (
            f["subdomains"] >= 3,
            "deep_subdomains",
            "Multiple subdomains may obscure the actual registered domain.",
            15,
        ),
        (f["unusual_port"], "unusual_port", "URL uses an uncommon web port.", 10),
        (f["length"] > 200, "long_url", "Unusually long URL can conceal destination details.", 10),
        (
            f["encoding"] >= 3,
            "encoded_url",
            "Repeated percent encoding obscures the visible URL.",
            10,
        ),
        (
            f["keywords"] >= 2,
            "sensitive_keywords",
            "URL combines account or credential-related terms.",
            15,
        ),
        (f["hyphens"] >= 3, "many_hyphens", "Hostname contains many hyphens.", 5),
        (not f["https"], "unencrypted_http", "HTTP does not encrypt traffic.", 10),
    ]
    indicators = [indicator(code, text, weight) for flag, code, text, weight in rules if flag]
    reputation = lookup(value)
    if reputation["matched"]:
        indicators.append(
            {
                "type": "known_phishing_url",
                "description": "Exact URL appears in the current Phishing.Database feed.",
                "weight": 0,
                "severity": "high",
                "source": "local_feed",
            }
        )
    return assemble(
        indicators,
        predict("url", value, features=f),
        sanitized_input=safe_url(value),
        features=f,
        reputation=reputation,
    )


class SafeHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text: list[str] = []
        self.links: list[tuple[str, str]] = []
        self.current: str | None = None
        self.label: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.current = dict(attrs).get("href")
            self.label = []

    def handle_data(self, data):
        self.text.append(data)
        if self.current:
            self.label.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.current:
            self.links.append((self.current, "".join(self.label)))
            self.current = None


def scan_email(
    sender: str,
    subject: str,
    content: str,
    reply_to: str = "",
    attachments: list | None = None,
    auth_headers: bool = False,
) -> dict:
    parser = SafeHTML()
    parser.feed(content)
    text = subject + " " + " ".join(parser.text)
    lower = text.lower()
    indicators = []
    sender_address = parseaddr(sender)[1].lower()
    reply_address = parseaddr(reply_to)[1].lower()
    sender_domain = sender_address.rpartition("@")[2]
    if reply_address and sender_domain != reply_address.rpartition("@")[2]:
        indicators.append(
            indicator("reply_to_mismatch", "Reply-To domain differs from the sender domain.", 20)
        )
    if any(
        word in lower
        for word in ["urgent", "immediately", "suspended", "within 24 hours", "final warning"]
    ):
        indicators.append(
            indicator("urgency", "Message pressures the recipient to act quickly.", 20)
        )
    if any(
        word in lower
        for word in [
            "verify your password",
            "enter your password",
            "confirm your account",
            "recovery phrase",
            "verification code",
        ]
    ):
        indicators.append(
            indicator("credential_request", "Message requests account secrets or credentials.", 30)
        )
    if any(
        word in lower for word in ["wire transfer", "gift card", "bank details", "payment overdue"]
    ):
        indicators.append(
            indicator(
                "financial_pressure",
                "Message contains payment or financial redirection language.",
                20,
            )
        )
    display_name = parseaddr(sender)[0].lower()
    if "@" in display_name and display_name != sender_address:
        indicators.append(
            indicator(
                "sender_display_mismatch", "Displayed address differs from the sender address.", 20
            )
        )
    from app.ml.features import BRANDS

    if any(
        name in display_name
        and not (sender_domain == domain or sender_domain.endswith("." + domain))
        for name, domain in BRANDS.items()
    ):
        indicators.append(
            indicator(
                "sender_brand",
                "Sender display name suggests a brand outside its expected domain.",
                25,
            )
        )
    candidates = list(
        dict.fromkeys(
            re.findall(r"https?://[^\s<>\"']+", content) + [link for link, _ in parser.links]
        )
    )
    urls = []
    highest = 0
    known_phishing_link = False
    ml_flagged_link = False
    for value in candidates[:50]:
        try:
            report = scan_url(value)
            highest = max(highest, report["risk_score"])
            known_phishing_link |= report["reputation"]["matched"]
            ml_flagged_link |= any(item["source"] == "ml" for item in report["indicators"])
            urls.append({"url": report["sanitized_input"], "risk_score": report["risk_score"]})
        except ValueError:
            continue
    if ml_flagged_link:
        indicators.append(
            {
                "type": "ml_embedded_link",
                "description": "An embedded URL hostname exceeds the model warning threshold.",
                "weight": 0,
                "severity": "high",
                "source": "ml",
            }
        )
    if known_phishing_link:
        indicators.append(
            {
                "type": "known_phishing_link",
                "description": "An embedded URL matches the current Phishing.Database feed.",
                "weight": 0,
                "severity": "high",
                "source": "local_feed",
            }
        )
    if highest >= 30:
        indicators.append(
            indicator(
                "suspicious_link",
                "At least one embedded URL has suspicious lexical indicators.",
                min(35, highest),
            )
        )
    for destination, label in parser.links[:50]:
        if label.strip().startswith(("http://", "https://")):
            try:
                if parse_url(destination)[1] != parse_url(label.strip())[1]:
                    indicators.append(
                        indicator(
                            "link_mismatch",
                            "Visible link hostname differs from its destination.",
                            25,
                        )
                    )
                    break
            except ValueError:
                continue
    attachments = attachments or []
    if any(
        item["extension"]
        in {".exe", ".js", ".vbs", ".scr", ".bat", ".cmd", ".iso", ".html", ".xlsm", ".docm"}
        for item in attachments
    ):
        indicators.append(
            indicator(
                "risky_attachment",
                "Attachment extension can carry executable or active content.",
                25,
            )
        )
    result = assemble(
        indicators,
        predict("email", text),
        sanitized_input="Email content not retained",
        extracted_urls=urls,
        sender_analysis={
            "domain": sender_domain.replace(".", "[.]"),
            "reply_to_mismatch": bool(
                reply_address and sender_domain != reply_address.rpartition("@")[2]
            ),
        },
        content_analysis={
            "characters": len(content),
            "links_analyzed": len(urls),
            "links_truncated": len(candidates) > 50,
        },
        attachments=attachments,
    )
    result["limitations"].append(
        "Email authentication headers are unverified and cannot establish trusted provenance."
    )
    result["limitations"].append(
        "English-language rules may miss other languages; no multilingual performance is claimed."
    )
    return result


def scan_eml(raw: bytes) -> dict:
    if not raw or len(raw) > 1_000_000:
        raise ValueError("EML must contain between 1 and 1,000,000 bytes")
    message = BytesParser(policy=policy.default).parsebytes(raw)
    if not any(message.get(name) for name in ("From", "Subject", "Date", "To")):
        raise ValueError("File does not contain recognizable email headers")
    bodies, attachments = [], []
    for index, part in enumerate(message.walk()):
        if index > 100:
            raise ValueError("Email contains too many MIME parts")
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            # Retain only metadata, never names or attachment payloads.
            extension = (
                "." + filename.rsplit(".", 1)[-1].lower()[:12]
                if filename and "." in filename
                else ""
            )
            attachments.append(
                {
                    "extension": extension,
                    "content_type": part.get_content_type(),
                    "size": len(part.get_payload(decode=True) or b""),
                }
            )
        elif part.get_content_type() in {"text/plain", "text/html"}:
            payload = part.get_payload(decode=True) or b""
            if not isinstance(payload, bytes):
                raise ValueError("Invalid MIME payload")
            try:
                bodies.append(
                    payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                )
            except LookupError:
                bodies.append(payload.decode("utf-8", errors="replace"))
    return scan_email(
        str(message.get("From", "")),
        str(message.get("Subject", "")),
        "\n".join(bodies)[:200_000],
        str(message.get("Reply-To", "")),
        attachments,
        bool(message.get("Authentication-Results")),
    )
