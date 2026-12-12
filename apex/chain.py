def correlate(findings):
    ids={f.id for f in findings}; mods={f.module for f in findings}; chains=[]
    def add(name,sev,score,needs,impact):
        chains.append({"name":name,"severity":sev,"priority":score,"requires":needs,"impact":impact})
    if "js-secrets" in mods and ("cors-wildcard-cred" in ids or "cors-wildcard" in ids):
        add("Exposed secret + permissive CORS -> account takeover path","critical",98,["js-secrets","cors"],
            "A leaked credential in client JS combined with permissive CORS lets an attacker site read authenticated API responses and pivot to account takeover.")
    if "csrf-missing" in ids and "cookie-samesite" in ids:
        add("Exploitable CSRF (no token + no SameSite)","critical",95,["csrf","cookies"],
            "State-changing forms lack anti-CSRF tokens and session cookies lack SameSite, so a malicious page can forge authenticated requests in the victim browser.")
    if any(i.startswith("exposed/.git") for i in ids):
        add("Source disclosure via exposed .git","critical",94,["exposed-files"],
            "Exposed .git allows full source reconstruction, revealing secrets, internal endpoints and further vulnerabilities.")
    if any(i.startswith("exposed/.env") for i in ids):
        add("Environment secrets disclosure via .env","critical",97,["exposed-files"],
            "Exposed .env typically contains database credentials and API keys enabling direct backend compromise.")
    if "clickjacking" in ids and "csrf-missing" in ids:
        add("Clickjacking + CSRF UI redress","high",82,["headers","csrf"],
            "Missing frame protection plus tokenless forms enables UI-redress attacks that trick users into performing sensitive actions.")
    if "open-redirect" in mods and "cookie-httponly" in ids:
        add("Open redirect + weak cookie flags -> phishing/session risk","high",78,["open-redirect","cookies"],
            "Trusted-domain redirects aid phishing while weak cookie flags increase session theft impact if XSS is found.")
    if "plain-http" in ids and "cookie-secure" in ids:
        add("Cleartext transport + insecure cookies -> session hijack","critical",93,["headers","cookies"],
            "HTTP transport with non-Secure cookies allows network attackers to capture sessions.")
    return sorted(chains,key=lambda c:-c["priority"])
