import re
import math
from urllib.parse import urlparse
import requests


# Known URL shortening services
SHORTENING_SERVICES = [
    'bit.ly', 'goo.gl', 't.co', 'tinyurl.com', 'ow.ly', 'is.gd',
    'buff.ly', 'j.mp', 'tr.im', 'cli.gs', 'qr.ae', 'adf.ly',
    'lnkd.in', 'db.tt', 'wp.me', 'su.pr', 'shorturl.at', 'rb.gy',
    'cutt.ly', 'shorte.st'
]

# Suspicious keywords commonly found in phishing URLs
SUSPICIOUS_KEYWORDS = [
    'login', 'verify', 'secure', 'account', 'update', 'bank',
    'confirm', 'password', 'signin', 'signup', 'credential',
    'suspend', 'restrict', 'unlock', 'validate', 'authenticate',
    'paypal', 'ebay', 'amazon', 'apple', 'microsoft', 'netflix',
    'wallet', 'billing', 'invoice', 'payment', 'refund'
]

# Suspicious TLDs often used for phishing
SUSPICIOUS_TLDS = [
    '.xyz', '.top', '.info', '.tk', '.ml', '.ga', '.cf', '.gq',
    '.buzz', '.club', '.work', '.click', '.link', '.space',
    '.online', '.site', '.website', '.stream', '.download'
]


def extract_features(url):
    """Extract all 16 features from a URL string."""
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        parsed = urlparse(url)
    except Exception:
        parsed = urlparse('http://invalid.com')

    domain = parsed.netloc or ''
    path = parsed.path or ''

    features = {
        'has_ip_address': check_ip_address(domain),
        'url_length': len(url),
        'is_shortened': check_shortened(domain),
        'has_at_symbol': 1 if '@' in url else 0,
        'has_double_slash_redirect': check_double_slash(url),
        'has_dash_in_domain': 1 if '-' in domain else 0,
        'subdomain_count': count_subdomains(domain),
        'has_https': 1 if parsed.scheme == 'https' else 0,
        'domain_length': len(domain),
        'digit_count': sum(c.isdigit() for c in url),
        'special_char_count': count_special_chars(url),
        'has_suspicious_keywords': check_suspicious_keywords(url),
        'path_depth': max(0, path.count('/') - 1) if path else 0,
        'has_suspicious_tld': check_suspicious_tld(domain),
        'entropy': calculate_entropy(url),
        'dot_count': url.count('.')
    }

    return features


def check_ip_address(domain):
    """Check if the domain is an IP address."""
    host = domain.split(':')[0]
    if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', host):
        return 1
    if re.match(r'^0x[0-9a-fA-F]+$', host):
        return 1
    if host.startswith('[') and host.endswith(']'):
        return 1
    return 0


def check_shortened(domain):
    """Check if URL uses a known shortening service."""
    domain_lower = domain.lower().split(':')[0]
    for service in SHORTENING_SERVICES:
        if domain_lower == service or domain_lower.endswith('.' + service):
            return 1
    return 0


def check_double_slash(url):
    """Check for double slash redirect after protocol."""
    pos = url.find('//')
    if pos >= 0:
        second_pos = url.find('//', pos + 2)
        if second_pos >= 0:
            return 1
    return 0


def count_subdomains(domain):
    """Count number of subdomains."""
    host = domain.split(':')[0]
    parts = host.split('.')
    return max(0, len(parts) - 2)


def count_special_chars(url):
    """Count special characters in URL."""
    special = set('%&#=?!$+,;')
    return sum(1 for c in url if c in special)


def check_suspicious_keywords(url):
    """Check for suspicious keywords in URL."""
    url_lower = url.lower()
    count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower)
    return min(count, 5)


def check_suspicious_tld(domain):
    """Check if domain uses a suspicious TLD."""
    domain_lower = domain.lower().split(':')[0]
    for tld in SUSPICIOUS_TLDS:
        if domain_lower.endswith(tld):
            return 1
    return 0


def calculate_entropy(url):
    """Calculate Shannon entropy of URL string."""
    if not url:
        return 0.0
    freq = {}
    for c in url:
        freq[c] = freq.get(c, 0) + 1
    length = len(url)
    entropy = -sum((cnt / length) * math.log2(cnt / length) for cnt in freq.values())
    return round(entropy, 4)


def get_risk_breakdown(features):
    """Generate human-readable risk analysis from features."""
    risks = []

    if features['has_ip_address']:
        risks.append({
            'feature': 'IP Address Detected',
            'level': 'danger',
            'icon': '🚨',
            'description': 'URL uses an IP address instead of a domain name — a common phishing technique to hide the true destination.'
        })

    if features['url_length'] > 75:
        lv = 'danger' if features['url_length'] > 100 else 'warning'
        risks.append({
            'feature': 'Excessive URL Length',
            'level': lv,
            'icon': '⚠️' if lv == 'warning' else '🚨',
            'description': f'URL is {features["url_length"]} characters long. Phishing URLs are often unusually long to hide suspicious content.'
        })

    if features['is_shortened']:
        risks.append({
            'feature': 'URL Shortener Detected',
            'level': 'warning',
            'icon': '⚠️',
            'description': 'URL uses a shortening service which can mask the true destination.'
        })

    if features['has_at_symbol']:
        risks.append({
            'feature': '@ Symbol in URL',
            'level': 'danger',
            'icon': '🚨',
            'description': 'The @ symbol can trick browsers into ignoring everything before it, redirecting to a different site.'
        })

    if features['has_double_slash_redirect']:
        risks.append({
            'feature': 'Double Slash Redirect',
            'level': 'warning',
            'icon': '⚠️',
            'description': 'URL contains a double slash (//) redirect which may send you to a different domain.'
        })

    if features['has_dash_in_domain']:
        risks.append({
            'feature': 'Dash in Domain',
            'level': 'warning',
            'icon': '⚠️',
            'description': 'Domain contains dashes — often used to mimic legitimate brands (e.g., paypal-login-secure.com).'
        })

    if features['subdomain_count'] > 2:
        lv = 'danger' if features['subdomain_count'] > 3 else 'warning'
        risks.append({
            'feature': 'Excessive Subdomains',
            'level': lv,
            'icon': '⚠️' if lv == 'warning' else '🚨',
            'description': f'URL has {features["subdomain_count"]} subdomains. Multiple subdomains can create deceptive URLs.'
        })

    if not features['has_https']:
        risks.append({
            'feature': 'No HTTPS',
            'level': 'warning',
            'icon': '⚠️',
            'description': 'URL does not use HTTPS encryption. Legitimate sites typically use HTTPS for security.'
        })

    if features['domain_length'] > 30:
        risks.append({
            'feature': 'Long Domain Name',
            'level': 'warning',
            'icon': '⚠️',
            'description': f'Domain is {features["domain_length"]} characters long. Unusually long domains are often suspicious.'
        })

    if features['digit_count'] > 5:
        risks.append({
            'feature': 'High Digit Count',
            'level': 'warning',
            'icon': '⚠️',
            'description': f'URL contains {features["digit_count"]} digits. Excessive numbers can indicate auto-generated phishing URLs.'
        })

    if features['special_char_count'] > 5:
        risks.append({
            'feature': 'Excessive Special Characters',
            'level': 'warning',
            'icon': '⚠️',
            'description': f'URL contains {features["special_char_count"]} special characters — may indicate obfuscation.'
        })

    if features['has_suspicious_keywords']:
        risks.append({
            'feature': 'Suspicious Keywords',
            'level': 'danger',
            'icon': '🚨',
            'description': 'URL contains keywords commonly used in phishing attacks (e.g., "login", "verify", "secure", "account").'
        })

    if features['path_depth'] > 4:
        risks.append({
            'feature': 'Deep URL Path',
            'level': 'warning',
            'icon': '⚠️',
            'description': f'URL has a path depth of {features["path_depth"]}. Deep paths can hide malicious content.'
        })

    if features['has_suspicious_tld']:
        risks.append({
            'feature': 'Suspicious TLD',
            'level': 'danger',
            'icon': '🚨',
            'description': 'Domain uses a top-level domain frequently associated with phishing and spam.'
        })

    if features['entropy'] > 4.5:
        risks.append({
            'feature': 'High URL Entropy',
            'level': 'warning',
            'icon': '⚠️',
            'description': f'URL has high randomness (entropy: {features["entropy"]}). Auto-generated URLs often have high entropy.'
        })

    if features['dot_count'] > 4:
        risks.append({
            'feature': 'Excessive Dots',
            'level': 'warning',
            'icon': '⚠️',
            'description': f'URL contains {features["dot_count"]} dots. Multiple dots can indicate subdomain abuse.'
        })

    if not risks:
        risks.append({
            'feature': 'No Threats Detected',
            'level': 'safe',
            'icon': '✅',
            'description': 'No suspicious indicators were found in this URL.'
        })

    return risks


def calculate_risk_score(features, prediction_proba):
    """Calculate a 0-100 risk score combining ML prediction and feature analysis."""
    # ML model probability contributes 60%
    ml_score = prediction_proba * 60

    # Feature-based score contributes 40%
    feature_score = 0
    if features['has_ip_address']:
        feature_score += 8
    if features['has_at_symbol']:
        feature_score += 6
    if features['has_suspicious_keywords']:
        feature_score += 5
    if features['has_suspicious_tld']:
        feature_score += 5
    if not features['has_https']:
        feature_score += 3
    if features['is_shortened']:
        feature_score += 3
    if features['url_length'] > 75:
        feature_score += 3
    if features['subdomain_count'] > 2:
        feature_score += 3
    if features['has_dash_in_domain']:
        feature_score += 2
    if features['entropy'] > 4.5:
        feature_score += 2

    feature_score = min(feature_score, 40)
    total = ml_score + feature_score
    return round(min(total, 100), 1)


def check_google_safe_browsing(url, api_key):
    """Check URL against Google Safe Browsing API.

    Returns dict with 'flagged' (bool) and 'threats' (list) keys,
    or None if the API call fails or no key is provided.
    """
    if not api_key:
        return None

    endpoint = f'https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}'
    payload = {
        'client': {
            'clientId': 'phishguard',
            'clientVersion': '1.0.0'
        },
        'threatInfo': {
            'threatTypes': [
                'SOCIAL_ENGINEERING', 'MALWARE',
                'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'
            ],
            'platformTypes': ['ANY_PLATFORM'],
            'threatEntryTypes': ['URL'],
            'threatEntries': [{'url': url}]
        }
    }

    try:
        response = requests.post(endpoint, json=payload, timeout=5)
        if response.status_code == 200:
            data = response.json()
            if 'matches' in data and len(data['matches']) > 0:
                threats = [m.get('threatType', 'UNKNOWN') for m in data['matches']]
                return {'flagged': True, 'threats': threats}
            return {'flagged': False, 'threats': []}
        return None
    except Exception:
        return None
