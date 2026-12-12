"""Pure lexical features: never performs DNS, HTTP, or page rendering."""

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import unquote, urlsplit

import numpy as np
import tldextract

extract_domain = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
KEYWORDS = ("login", "verify", "secure", "account", "update", "password", "wallet", "signin")
BRANDS = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "google": "google.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
}


def parse_url(value: str):
    if re.search(r"[\x00-\x1f\x7f]", value):
        raise ValueError("URL contains control characters")
    value = value.strip()
    if not value or len(value) > 8192 or re.search(r"[\x00-\x20\x7f\\]", value):
        raise ValueError("URL contains invalid whitespace or control characters")
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Use a complete http:// or https:// URL")
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        if len(host) > 253 or any(not part or len(part) > 63 for part in host.split(".")):
            raise ValueError("Invalid hostname")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"[a-z0-9.-]+", host):
                raise ValueError("Invalid hostname") from None
        _ = parsed.port
    except (UnicodeError, ValueError) as exc:
        raise ValueError(str(exc)) from None
    return parsed, host


def domain_group(value: str) -> str:
    _, host = parse_url(value)
    return extract_domain(host).top_domain_under_public_suffix or host


def model_hostname(value: str) -> str:
    """Version 2 input ignores scheme, root slash, path and query formatting."""
    _, host = parse_url(value)
    return host.removeprefix("www.")


def hostname_vectors(hosts):
    """Numeric hostname structure complements character patterns in the v2 pipeline."""
    rows = []
    for host in hosts:
        labels = host.split(".")
        counts = Counter(host)
        entropy = -sum((n / len(host)) * math.log2(n / len(host)) for n in counts.values())
        rows.append(
            [
                len(host),
                len(labels),
                host.count("-"),
                sum(c.isdigit() for c in host) / len(host),
                max(map(len, labels)),
                entropy,
                len(extract_domain(host).subdomain.split("."))
                if extract_domain(host).subdomain
                else 0,
                sum(word in host for word in KEYWORDS),
                int("xn--" in host),
            ]
        )
    return np.asarray(rows, dtype=float)


def url_features(value: str) -> dict[str, float]:
    parsed, host = parse_url(value)
    lower = unquote(value).lower()
    try:
        ipaddress.ip_address(host)
        ip = 1
    except ValueError:
        ip = 0
    registered = extract_domain(host).top_domain_under_public_suffix or host
    brand = sum(name in host and registered != domain for name, domain in BRANDS.items())
    counts = Counter(value)
    entropy = -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())
    return {
        "length": len(value),
        "host_length": len(host),
        "subdomains": max(0, len(extract_domain(host).subdomain.split(".")))
        if extract_domain(host).subdomain
        else 0,
        "dots": value.count("."),
        "digits": sum(c.isdigit() for c in value) / len(value),
        "special": sum(not c.isalnum() for c in value) / len(value),
        "ip_host": ip,
        "unusual_port": int(parsed.port is not None and parsed.port not in {80, 443}),
        "encoding": value.count("%"),
        "punycode": int("xn--" in host),
        "userinfo": int(parsed.username is not None),
        "keywords": sum(word in lower for word in KEYWORDS),
        "brand_impersonation": brand,
        "path_length": len(parsed.path),
        "path_depth": parsed.path.count("/"),
        "query_length": len(parsed.query),
        "query_params": parsed.query.count("&") + bool(parsed.query),
        "hyphens": host.count("-"),
        "entropy": entropy,
        "https": int(parsed.scheme == "https"),
    }


def safe_url(value: str) -> str:
    """Persist only a defanged hostname; paths, credentials and query values stay private."""
    parsed, host = parse_url(value)
    return f"{parsed.scheme.replace('http', 'hxxp')}://{host.replace('.', '[.]')} / [path and query omitted]"
