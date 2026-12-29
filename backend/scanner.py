import httpx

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

async def run_passive_scan(target_url: str) -> dict:
    # Start at a perfect 100 and subtract points for each failed security condition
    score = 100
    findings = []

    # Open an async HTTP client, follow redirects (e.g., HTTP -> HTTPS), and abort after 10 seconds
    async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
        response = await client.get(target_url)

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