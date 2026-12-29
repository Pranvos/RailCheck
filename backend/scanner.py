import ipaddress
import socket
from urllib.parse import urljoin, urlparse
import httpx

MAX_REDIRECTS = 5  # Caps how many redirect hops (301/302) the scanner follows so a target cannot trap the server in an infinite redirect loop.
ALLOWED_SCHEMES = {"https"}  # Blocks unencrypted http:// and dangerous URL schemes like file://, ftp://, or gopher://.

# Defines the baseline HTTP security headers every production site should send.
# Tuple structure: (header_name, severity, issue_title, explanation, remediation_header)
SECURITY_HEADERS = [
    (
        "Strict-Transport-Security",
        "high",
        "Missing HSTS Header",
        "Browsers allow unencrypted HTTP downgrade attacks without Strict-Transport-Security.",
        "Strict-Transport-Security: max-age=31536000; includeSubDomains"
    ),
    (
        "Content-Security-Policy",
        "medium",
        "Missing Content-Security-Policy",
        "No CSP header restricts where scripts and assets load from, increasing XSS risk.",
        "Content-Security-Policy: default-src 'self';"
    ),
    (
        "X-Content-Type-Options",
        "low",
        "Missing X-Content-Type-Options",
        "Browsers might MIME-sniff responses away from the declared content type.",
        "X-Content-Type-Options: nosniff"
    ),
    (
        "X-Frame-Options",
        "medium",
        "Missing X-Frame-Options",
        "Attackers can embed this site inside an iframe for clickjacking.",
        "X-Frame-Options: DENY"
    ),
]


class UnsafeTargetError(ValueError):
    """Raised when a target URL or redirect destination resolves to a private, local, or disallowed address."""


def validate_public_target(url: str) -> str:
    """Validates URL scheme, hostname, and all resolved IP addresses against restricted network ranges."""
    # Break the URL into parts (scheme, hostname, port, path) so each component can be inspected safely
    parsed = urlparse(url)

    # Reject non-HTTPS schemes (such as http:// or file://) and malformed URLs missing a domain name
    if parsed.scheme not in ALLOWED_SCHEMES or not parsed.hostname:
        raise UnsafeTargetError("Only valid https:// URLs are permitted.")

    # Normalize the hostname to lowercase and block local machine or internal mDNS names
    hostname = parsed.hostname.lower()
    if hostname == "localhost" or hostname.endswith(".local"):
        raise UnsafeTargetError("Localhost and .local hostnames are blocked.")

    # Use the explicit port if provided in the URL, otherwise default to standard HTTPS port 443
    port = parsed.port or 443

    # Resolve the domain name to its underlying IPv4/IPv6 addresses before making any network request
    try:
        addr_info = socket.getaddrinfo(hostname, port)
    except socket.gaierror as exc:
        raise UnsafeTargetError(f"Could not resolve hostname: {hostname}") from exc

    # Ensure DNS returned at least one valid socket address record
    if not addr_info:
        raise UnsafeTargetError(f"No DNS records found for {hostname}.")

    # Inspect every resolved IP address to prevent SSRF attacks targeting internal infrastructure
    for _, _, _, _, sockaddr in addr_info:
        ip = ipaddress.ip_address(sockaddr[0])
        if (
            ip.is_private        # Blocks internal LAN ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
            or ip.is_loopback    # Blocks loopback addresses (127.0.0.1, ::1)
            or ip.is_link_local  # Blocks cloud metadata services (169.254.169.254)
            or ip.is_multicast   # Blocks multicast broadcast addresses
            or ip.is_reserved    # Blocks IETF reserved address blocks
            or ip.is_unspecified # Blocks 0.0.0.0 or ::
        ):
            raise UnsafeTargetError(f"Target resolves to restricted IP range: {ip}")

    return url


async def fetch_with_safe_redirects(client: httpx.AsyncClient, url: str) -> httpx.Response:
    """Fetches a URL manually, validating every redirect hop before connecting and enforcing MAX_REDIRECTS."""
    # Validate the initial target URL before sending the first network packet
    current_url = validate_public_target(url)

    # Loop up to MAX_REDIRECTS + 1 times (1 initial request + up to 5 redirect hops)
    for _ in range(MAX_REDIRECTS + 1):
        # Disable automatic redirects so httpx never jumps to an unvalidated internal Location header
        response = await client.get(current_url, follow_redirects=False)

        # If the server returns a 301/302/307/308 redirect, resolve the relative path and re-validate the new target
        if response.is_redirect and "location" in response.headers:
            next_url = urljoin(current_url, response.headers["location"])
            current_url = validate_public_target(next_url)
            continue

        # Return the final non-redirect response once reached
        return response

    # Abort if the server keeps redirecting past MAX_REDIRECTS
    raise UnsafeTargetError(f"Exceeded maximum redirect limit ({MAX_REDIRECTS}).")


async def run_passive_scan(target_url: str) -> dict:
    # Start at a perfect 100 and subtract points for each failed security condition
    score = 100
    findings = []

    # Open an async HTTP client with a 10-second timeout and fetch using manual SSRF-safe redirect checks
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await fetch_with_safe_redirects(client, target_url)

    # Extract case-insensitive response headers returned by the target server
    headers = response.headers

    # CONDITION 1: Missing vs. Present HTTP Security Headers
    # Checks whether the server enforces browser-level protections against downgrade attacks,
    # Cross-Site Scripting (XSS), MIME-type confusion, and iframe clickjacking.
    for header_name, severity, title, desc, fix in SECURITY_HEADERS:
        if header_name not in headers:
            # Header is absent: deduct points weighted by risk severity and log a failure
            penalty = {"high": 20, "medium": 15, "low": 10}[severity]
            score -= penalty
            findings.append({
                "severity": severity,
                "category": "headers",
                "title": title,
                "description": desc,
                "fix_snippet": fix
            })
        else:
            # Header is present: keep score intact and record a passed check for the report
            findings.append({
                "severity": "passed",
                "category": "headers",
                "title": f"{header_name} Present",
                "description": f"Server returned {header_name}: {headers[header_name]}",
                "fix_snippet": None
            })

    # CONDITION 2: Overly Permissive CORS Policy
    # Checks if Access-Control-Allow-Origin equals "*", which permits any external website
    # to read API or page responses from a logged-in visitor's browser.
    if headers.get("Access-Control-Allow-Origin") == "*":
        score -= 15
        findings.append({
            "severity": "medium",
            "category": "cors",
            "title": "Wildcard CORS Policy",
            "description": "Access-Control-Allow-Origin is set to *, allowing any website to read responses.",
            "fix_snippet": "Access-Control-Allow-Origin: https://your-frontend-domain.com"
        })

    # CONDITION 3: Insecure Session Cookie Attributes
    # Loops through every Set-Cookie header and checks two mandatory flags:
    # - HttpOnly: blocks JavaScript (document.cookie) from stealing session tokens during an XSS attack
    # - Secure: stops browsers from transmitting the cookie over unencrypted HTTP connections
    for raw_cookie in response.headers.get_list("set-cookie"):
        lower_cookie = raw_cookie.lower()
        cookie_name = raw_cookie.split("=", 1)[0]
        if "httponly" not in lower_cookie or "secure" not in lower_cookie:
            score -= 10
            findings.append({
                "severity": "medium",
                "category": "cookies",
                "title": f"Insecure Cookie Flags ({cookie_name})",
                "description": "Cookie lacks HttpOnly or Secure attributes.",
                "fix_snippet": f"Set-Cookie: {cookie_name}=<value>; Secure; HttpOnly; SameSite=Lax"
            })

    # CONDITION 4: Score Floor & Letter Grade Mapping
    # Prevents multiple deductions from pushing the score below 0, then maps the numeric
    # score to an A-F letter grade for quick dashboard display.
    score = max(0, score)
    grade = (
        "A" if score >= 90 else
        "B" if score >= 80 else
        "C" if score >= 70 else
        "D" if score >= 60 else
        "F"
    )
    return {"score": score, "grade": grade, "findings": findings}