"""
get_token.py  –  Kia / Hyundai Connect OAuth2 refresh-token helper (Europe)

Kia flow (pure HTTP — no browser needed):
  1. GET CCSP authorize URL to seed the session with an 'account' cookie.
  2. POST /auth/account/signin with CCSP client_id + credentials.
     The 302 response redirects to the CCSP redirect endpoint with code=.
  3. Exchange the authorization code at the IdP token endpoint for
     access + refresh tokens.

Hyundai flow (Playwright + route interception):
  1. Browser opens the Hyundai login page.
  2. You log in manually.
  3. Press ENTER, script navigates to the CCSP authorize URL.
  4. Playwright intercepts the redirect that carries the authorization code.

Usage
-----
    python get_token.py                                                 # interactive
    python get_token.py --brand 1 --email user@example.com --password X # Kia automated
    python get_token.py --debug                                         # verbose logging
"""

import base64
import random
import re
import sys
import subprocess
import time
import uuid
from urllib.parse import parse_qs, urlparse

import requests

DEBUG = "--debug" in sys.argv


def _get_arg(flag):
    """Return the value after --flag in sys.argv, or None."""
    for i, a in enumerate(sys.argv[:-1]):
        if a == flag:
            return sys.argv[i + 1]
    return None

_CLI_EMAIL    = _get_arg("--email")
_CLI_PASSWORD = _get_arg("--password")
_CLI_BRAND    = _get_arg("--brand")

# ---------------------------------------------------------------------------
# Brand configs
# ---------------------------------------------------------------------------
KIA_EU = {
    "name": "Kia",
    "status": "confirmed",
    "ccsp_service_id": "fdc85c00-0a2f-4c64-bcb4-2cfb1500730a",
    "ccsp_secret":     "secret",
    "base_url":   "prd.eu-ccapi.kia.com:8080",
    "idp_host":   "https://idpconnect-eu.kia.com",
    "token_url":  "https://idpconnect-eu.kia.com/auth/api/v2/user/oauth2/token",
    "redirect_url_final": "https://prd.eu-ccapi.kia.com:8080/api/v1/user/oauth2/redirect",
}

HYUNDAI_EU = {
    "name": "Hyundai",
    "status": "experimental",
    "client_id":    "6d477c38-3ca4-4cf3-9557-2a1929a94654",
    "client_secret":"KUy49XxPzLpLuoK0xhBC77W6VXhmtQR9iQhmIFjjoY4IpxsV",
    "token_url":    "https://idpconnect-eu.hyundai.com/auth/api/v2/user/oauth2/token",
    "login_url": (
        "https://idpconnect-eu.hyundai.com/auth/api/v2/user/oauth2/authorize"
        "?client_id=peuhyundaiidm-ctb"
        "&redirect_uri=https%3A%2F%2Fctbapi.hyundai-europe.com%2Fapi%2Fauth"
        "&nonce=&state=EN_&scope=openid+profile+email+phone&response_type=code"
        "&connector_client_id=peuhyundaiidm-ctb"
        "&connector_scope=&connector_session_key=&country=&captcha=1"
        "&ui_locales=en-US&lang=en"
    ),
    "redirect_url": (
        "https://idpconnect-eu.hyundai.com/auth/api/v2/user/oauth2/authorize"
        "?response_type=code"
        "&client_id=6d477c38-3ca4-4cf3-9557-2a1929a94654"
        "&redirect_uri=https://prd.eu-ccapi.hyundai.com:8080/api/v1/user/oauth2/token"
        "&lang=en&state=ccsp"
    ),
    "redirect_url_final": "https://prd.eu-ccapi.hyundai.com:8080/api/v1/user/oauth2/token",
    "user_agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/125.0.0.0 Safari/537.36_CCS_APP_AOS"
    ),
}

BRANDS = {"1": KIA_EU, "2": HYUNDAI_EU}


def _dbg(msg):
    if DEBUG:
        print(f"[DEBUG] {msg}")


# ---------------------------------------------------------------------------
# Playwright setup (Hyundai only)
# ---------------------------------------------------------------------------

def _ensure_playwright():
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except ImportError:
        print("[...] Installing playwright...")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "playwright", "-q"],
            check=True,
        )
    subprocess.run(
        [sys.executable, "-m", "playwright", "install", "chromium"],
        check=True,
        capture_output=not DEBUG,
    )


# ---------------------------------------------------------------------------
# Kia EU: pure HTTP flow
# ---------------------------------------------------------------------------

def _kia_get_code(brand: dict, email: str, password: str) -> str:
    """
    Kia EU authorization code — pure HTTP, no browser needed.

    1. GET CCSP authorize to seed session with 'account' cookie
    2. POST sign-in with CCSP client_id → 302 with code= in Location
    """
    UA = ("Mozilla/5.0 (Linux; Android 4.1.1; Galaxy Nexus Build/JRO03C) "
          "AppleWebKit/535.19 (KHTML, like Gecko) "
          "Chrome/18.0.1025.166 Mobile Safari/535.19")

    session = requests.Session()
    session.headers.update({"User-Agent": UA})

    # Step 1: Seed session with CCSP cookies
    cookies_url = (
        f"https://{brand['base_url']}/api/v1/user/"
        f"oauth2/authorize?response_type=code&state=test"
        f"&client_id={brand['ccsp_service_id']}"
        f"&redirect_uri=https://{brand['base_url']}/api/v1/user/oauth2/redirect"
        f"&lang=en"
    )
    _dbg("Step 1: GET CCSP authorize (seed cookies)")
    session.get(cookies_url, timeout=15)
    _dbg(f"  Cookies: {list(session.cookies.keys())}")

    # Step 2: Sign in with CCSP client_id → code in redirect
    signin_url = brand["idp_host"] + "/auth/account/signin"
    ccsp_redirect = f"https://{brand['base_url']}/api/v1/user/oauth2/redirect"

    _dbg("Step 2: POST sign-in with CCSP client_id")
    resp = session.post(
        signin_url,
        headers={"content-type": "application/x-www-form-urlencoded"},
        data={
            "client_id": brand["ccsp_service_id"],
            "encryptedPassword": "false",
            "username": email,
            "password": password,
            "redirect_uri": ccsp_redirect,
            "state": "ccsp",
            "remember_me": "false",
        },
        allow_redirects=False,
        timeout=15,
    )
    _dbg(f"  Status: {resp.status_code}")
    _dbg(f"  Location: {resp.headers.get('Location', 'NONE')[:200]}")

    # Extract code from redirect chain
    for step in range(15):
        loc = resp.headers.get("Location", "")
        match = re.search(r"[?&]code=([^&]+)", loc)
        if match:
            code = match.group(1)
            _dbg(f"  Code found at step {step}: {code[:30]}...")
            return code

        if not loc or resp.status_code not in (301, 302, 303):
            break

        _dbg(f"  Redirect {step}: {loc[:120]}")
        resp = session.get(loc, allow_redirects=False, timeout=15)

    raise Exception(
        f"Authorization code not found. "
        f"Last HTTP {resp.status_code}. Run with --debug for details."
    )


# ---------------------------------------------------------------------------
# Hyundai flow (Playwright + route interception)
# ---------------------------------------------------------------------------

def _hyundai_get_code_via_playwright(brand: dict) -> str:
    from playwright.sync_api import sync_playwright

    captured = []

    def _on_route(route):
        url = route.request.url
        redirect_base = brand["redirect_url_final"].split("?")[0]
        match = re.search(r"[?&]code=([^&]+)", url)
        if match and redirect_base in url:
            captured.append(match.group(1))
            _dbg(f"Code intercepted: {captured[-1][:30]}...")
            route.abort()
        else:
            route.continue_()

    def _on_request(req):
        _dbg(f"Request: {req.url[:100]}")

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=False,
            args=["--disable-blink-features=AutomationControlled"],
        )
        ctx = browser.new_context(
            viewport={"width": 1100, "height": 850},
            user_agent=brand["user_agent"],
        )
        page = ctx.new_page()
        redirect_base = brand["redirect_url_final"].split("?")[0]
        page.route(f"{redirect_base}**", _on_route)
        if DEBUG:
            page.on("request", _on_request)

        print("Opening Hyundai (Europe) login page...")
        page.goto(brand["login_url"])

        print("\n" + "=" * 55)
        print("Please log in manually in the browser window.")
        print("=" * 55)
        input("\n>> Press ENTER once you have logged in... ")

        print("[...] Navigating to authorization URL...")
        page.goto(brand["redirect_url"])

        print("[...] Waiting for authorization code (up to 120s)...")
        try:
            page.wait_for_url(re.compile(r"code="), timeout=120_000)
        except Exception:
            pass

        if not captured:
            match = re.search(r"[?&]code=([^&]+)", page.url)
            if match:
                captured.append(match.group(1))

        browser.close()

    if not captured:
        raise Exception("Authorization code not found. Try --debug for details.")
    return captured[0]


# ---------------------------------------------------------------------------
# Token exchange
# ---------------------------------------------------------------------------

def _exchange_code(brand: dict, code: str):
    """POST authorization code to token endpoint and print the result."""
    data = {
        "grant_type":   "authorization_code",
        "code":         code,
        "redirect_uri": brand.get("redirect_url_final"),
        "client_id":    brand.get("ccsp_service_id") or brand.get("client_id"),
        "client_secret":brand.get("ccsp_secret") or brand.get("client_secret"),
    }
    _dbg(f"Token POST to {brand['token_url']}")
    resp = requests.post(brand["token_url"], data=data, timeout=30)
    _dbg(f"Token response {resp.status_code}: {resp.text[:200]}")

    if resp.status_code == 200:
        tokens = resp.json()
        rt = tokens.get("refresh_token")
        at = tokens.get("access_token")
        if rt and at:
            print(
                f"\n[OK] Your tokens are:\n\n"
                f"- Refresh Token: {rt}\n"
                f"- Access Token:  {at}"
            )
        else:
            print(f"\n[ERROR] Unexpected token response:\n{tokens}")
    else:
        print(
            f"\n[ERROR] Token exchange failed!\n"
            f"Status: {resp.status_code}\n{resp.text}"
        )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    if DEBUG:
        print("[DEBUG] Debug mode enabled.\n")

    if _CLI_BRAND and _CLI_BRAND in BRANDS:
        choice = _CLI_BRAND
    else:
        print("Select your brand:\n")
        for key, b in BRANDS.items():
            label = " -- experimental" if b["status"] == "experimental" else ""
            print(f"  {key}) {b['name']}{label}")
        print()
        while True:
            choice = input(f"Enter brand (1-{len(BRANDS)}): ").strip()
            if choice in BRANDS:
                break
            print("Invalid choice.")

    brand = BRANDS[choice]
    print(f"\n-> {brand['name']} (Europe) selected.\n")
    if brand["status"] == "experimental":
        print("=" * 60)
        print("NOTE: This brand is experimental.")
        print("=" * 60 + "\n")

    try:
        if brand["name"] == "Kia":
            if not _CLI_EMAIL or not _CLI_PASSWORD:
                email = input("Email: ").strip()
                password = input("Password: ").strip()
            else:
                email, password = _CLI_EMAIL, _CLI_PASSWORD

            code = _kia_get_code(brand, email=email, password=password)
            print("[OK] Authorization code obtained.")
            _exchange_code(brand, code)
        else:
            _ensure_playwright()
            code = _hyundai_get_code_via_playwright(brand)
            print("[OK] Authorization code found.")
            _exchange_code(brand, code)

    except KeyboardInterrupt:
        print("\n[ERROR] Interrupted by user.")
    except Exception as e:
        print(f"[ERROR] {e}")
        if DEBUG:
            import traceback
            traceback.print_exc()


if __name__ == "__main__":
    main()
