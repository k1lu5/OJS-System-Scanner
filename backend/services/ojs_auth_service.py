from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests


class LoginFormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self._current_form = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self._current_form = {
                "action": attrs.get("action", ""),
                "method": attrs.get("method", "post").lower(),
                "inputs": {}
            }
        elif tag == "input" and self._current_form is not None:
            name = attrs.get("name")
            if name:
                self._current_form["inputs"][name] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return

        attrs = dict(attrs)
        href = attrs.get("href")
        if href:
            self.links.append(href)


def _same_origin(base_url, candidate_url):
    base = urlparse(base_url)
    candidate = urlparse(candidate_url)
    return candidate.scheme in ("http", "https") and candidate.netloc == base.netloc


def _cookie_header(session):
    return "; ".join(
        f"{cookie.name}={cookie.value}"
        for cookie in session.cookies
    )


def _looks_logged_in(response_text):
    text = response_text.lower()
    logged_in_markers = [
        "logout",
        "sign out",
        "userhome",
        "dashboard",
        "submissions",
        "editorial",
        "profile"
    ]
    login_markers = [
        'name="password"',
        "forgot your password",
        "login"
    ]
    return any(marker in text for marker in logged_in_markers) and not all(
        marker in text for marker in login_markers
    )


def _candidate_login_urls(base_url):
    return [
        urljoin(base_url, "/index.php/index/login"),
        urljoin(base_url, "/index/login"),
        urljoin(base_url, "/login"),
        base_url,
    ]


def login_ojs(base_url, username, password):
    session = requests.Session()
    session.headers.update({"User-Agent": "OJS-Authenticated-Scanner/1.0"})

    try:
        login_page = None
        login_url = None
        for candidate_url in _candidate_login_urls(base_url):
            response = session.get(candidate_url, timeout=10, verify=True, allow_redirects=True)
            if response.status_code >= 500:
                continue
            if "password" in response.text.lower() or "login" in response.url.lower():
                login_page = response
                login_url = response.url
                break

        if not login_page or not login_url:
            return {
                "ok": False,
                "session": None,
                "cookie_header": "",
                "authenticated_urls": [],
                "error": "OJS login page was not found."
            }

        parser = LoginFormParser()
        parser.feed(login_page.text)
        login_forms = [
            form for form in parser.forms
            if "password" in form["inputs"] or any("user" in key.lower() for key in form["inputs"])
        ]
        login_form = login_forms[0] if login_forms else {"action": login_url, "inputs": {}}

        action = login_form.get("action") or login_url
        action_url = urljoin(login_url, action)
        payload = dict(login_form.get("inputs", {}))
        payload.update({
            "username": username,
            "password": password,
        })

        response = session.post(action_url, data=payload, timeout=15, verify=True, allow_redirects=True)
        if not _looks_logged_in(response.text):
            return {
                "ok": False,
                "session": None,
                "cookie_header": "",
                "authenticated_urls": [],
                "error": "OJS login failed. Check username, password, and target login URL."
            }

        authenticated_urls = crawl_authenticated_ojs(session, base_url, response.url)
        return {
            "ok": True,
            "session": session,
            "cookie_header": _cookie_header(session),
            "authenticated_urls": authenticated_urls,
            "error": ""
        }
    except requests.RequestException as exc:
        return {
            "ok": False,
            "session": None,
            "cookie_header": "",
            "authenticated_urls": [],
            "error": f"OJS authentication request failed: {exc}"
        }


def crawl_authenticated_ojs(session, base_url, start_url, limit=20):
    queue = [
        start_url,
        urljoin(base_url, "/index.php/index/user"),
        urljoin(base_url, "/index.php/index/dashboard"),
        urljoin(base_url, "/index.php/index/submissions"),
    ]
    visited = []
    seen = set()
    blocked_terms = ("logout", "signout", "sign-out", "delete", "remove")

    while queue and len(visited) < limit:
        current_url = queue.pop(0)
        if current_url in seen or not _same_origin(base_url, current_url):
            continue
        if any(term in current_url.lower() for term in blocked_terms):
            continue

        seen.add(current_url)
        try:
            response = session.get(current_url, timeout=10, verify=True, allow_redirects=True)
        except requests.RequestException:
            continue

        if response.status_code >= 400:
            continue

        final_url = response.url
        if final_url not in visited and _same_origin(base_url, final_url):
            visited.append(final_url)

        parser = LinkParser()
        parser.feed(response.text)
        for href in parser.links:
            next_url = urljoin(final_url, href.split("#", 1)[0])
            if next_url not in seen and _same_origin(base_url, next_url):
                queue.append(next_url)

    return visited
