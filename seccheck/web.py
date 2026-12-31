"""웹사이트 수동(passive) 점검.

브라우저가 페이지를 한 번 여는 수준의 GET 요청만 보낸다. 공격 문자열, 폼 전송,
로그인 시도, 경로 대입은 하지 않는다. 노출 파일 확인은 소유자가 --owned를 붙일 때만 한다.
"""

from __future__ import annotations

import datetime as dt
import http.client
import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

from . import deps
from .model import Finding, Report

TIMEOUT = 15
MAX_BODY = 2_000_000
MAX_SCRIPTS = 10
MAX_REDIRECTS = 5
DELAY = 0.3
MAX_SITES_AT_ONCE = 4
RETRY_DELAY = 2
HSTS_MIN = 15552000  # 180일

BANNERS = [
    ("jquery", re.compile(r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)")),
    ("jquery-ui", re.compile(r"jQuery UI - v(\d+\.\d+\.\d+)")),
    ("bootstrap", re.compile(r"Bootstrap(?:\.js)? v(\d+\.\d+\.\d+)")),
    ("vue", re.compile(r"Vue\.js v(\d+\.\d+\.\d+)")),
    ("angular", re.compile(r"AngularJS v(\d+\.\d+\.\d+)")),
    ("axios", re.compile(r"(?i)axios v(\d+\.\d+\.\d+)")),
    ("dompurify", re.compile(r"DOMPurify (\d+\.\d+\.\d+)")),
]
# (경로, 실제 노출인지 본문으로 확인하는 패턴, 심각도, 설명)
EXPOSED = [
    ("/.env", re.compile(rb"\A(?!\s*<)(?:.*\n)*?[A-Z][A-Z0-9_]+=\S", re.M), "critical", "환경 변수 파일"),
    ("/.git/HEAD", re.compile(rb"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)"), "high", "Git 저장소"),
    ("/phpinfo.php", re.compile(rb"<title>[^<]*phpinfo\(\)"), "medium", "phpinfo 페이지"),
    ("/server-status", re.compile(rb"<title>Apache Status"), "medium", "Apache 상태 페이지"),
    ("/WEB-INF/web.xml", re.compile(rb"<web-app[\s>]"), "high", "Java 웹 설정 파일"),
    ("/elmah.axd", re.compile(rb"(?i)<title>[^<]*Error log for"), "medium", ".NET 오류 기록(ELMAH)"),
    ("/wp-config.php.bak", re.compile(rb"DB_PASSWORD"), "critical", "WordPress 설정 백업"),
    ("/actuator/env", re.compile(rb'"propertySources"'), "high", "Spring Actuator 환경 정보"),
]


# 사이트를 만든 기술 표시: (이름, 응답 헤더와 쿠키 패턴, 본문 패턴)
TECH = [
    ("WordPress", None, re.compile(r"/wp-(?:content|includes)/")),
    ("Drupal", re.compile(r"(?i)x-generator: drupal|x-drupal-"), re.compile(r"/sites/default/files/|drupal-settings-json")),
    ("Joomla", None, re.compile(r"/media/system/js/|content=\"Joomla!")),
    ("Laravel", re.compile(r"(?i)laravel_session"), None),
    ("PHP", re.compile(r"(?i)x-powered-by: php|PHPSESSID"), None),
    ("Django", re.compile(r"(?i)set-cookie: (?:csrftoken|django)"), re.compile(r"csrfmiddlewaretoken")),
    ("Java", re.compile(r"JSESSIONID"), None),
    ("ASP.NET", re.compile(r"(?i)x-aspnet|x-powered-by: asp\.net|\.AspNetCore\.|ASP\.NET_SessionId"), re.compile(r"__VIEWSTATE")),
    ("Ruby on Rails", None, re.compile(r"<meta name=\"csrf-param\" content=\"authenticity_token\"")),
    ("Express", re.compile(r"(?i)x-powered-by: express|connect\.sid"), None),
    ("Next.js", re.compile(r"(?i)x-powered-by: next\.js"), re.compile(r"/_next/static/|__NEXT_DATA__")),
    ("Nuxt", None, re.compile(r"/_nuxt/|__NUXT__")),
]  # fmt: skip


class WebError(Exception):
    pass


@dataclass
class Response:
    url: str
    status: int
    headers: http.client.HTTPMessage
    body: bytes


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def get(url: str) -> Response:
    """GET. 연결에 실패하거나 서버가 잠시 바쁘면 한 번만 더 시도한다."""
    try:
        response = _get_once(url)
        if response.status not in (502, 503, 504):
            return response
    except WebError:
        pass
    time.sleep(RETRY_DELAY)
    return _get_once(url)


def _ascii_url(url: str) -> str:
    """한글 도메인과 경로를 실제 요청에 쓰는 표기로 바꾼다."""
    if url.isascii():
        return url
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").encode("idna").decode()
        port = f":{parts.port}" if parts.port else ""
    except ValueError as exc:
        raise WebError(f"{url} 은 올바른 주소가 아닙니다. http:// 또는 https:// 주소를 입력하세요.") from exc
    path, query = (quote(p, safe="/%:=&?~+!$,;'@()*[]") for p in (parts.path, parts.query))
    return urlunsplit((parts.scheme, host + port, path, query, ""))


def _get_once(url: str) -> Response:
    """리다이렉트는 따라가지 않고 그대로 돌려준다."""
    url = _ascii_url(url)
    request = urllib.request.Request(url, headers={"User-Agent": "seccheck (passive scan)"}, method="GET")
    try:
        with _opener.open(request, timeout=TIMEOUT) as r:
            return Response(url, r.status, r.headers, r.read(MAX_BODY))
    except urllib.error.HTTPError as r:
        with r:
            return Response(url, r.code, r.headers, r.read(MAX_BODY))
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, ssl.SSLCertVerificationError):
            raise
        raise WebError(f"{url} 에 연결하지 못했습니다: {exc.reason}") from exc
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise WebError(f"{url} 에 연결하지 못했습니다: {exc}") from exc


def _site(url: str) -> str:
    return (urlsplit(url).hostname or "").removeprefix("www.")


def _is_local(url: str) -> bool:
    """공유기 안쪽이나 내 컴퓨터 주소. 이름을 조회하지 않고 주소 모양만 본다."""
    host = urlsplit(url).hostname or ""
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return "." not in host or host.endswith((".local", ".lan", ".localhost", ".internal", ".home.arpa"))


def fetch_page(url: str) -> Response:
    """같은 사이트 안의 리다이렉트만 따라간다. 다른 사이트는 점검 대상이 아니다."""
    start = _site(url)
    for _ in range(MAX_REDIRECTS + 1):
        response = get(url)
        location = response.headers.get("Location")
        if response.status not in (301, 302, 303, 307, 308) or not location:
            return response
        target = urljoin(url, location)
        if urlsplit(target).scheme not in ("http", "https") or _site(target) != start:
            raise WebError(f"다른 사이트({target})로 이동해 중단했습니다. 그 사이트를 점검하려면 주소를 직접 입력하세요.")
        url = target
    raise WebError("리다이렉트가 너무 많아 중단했습니다.")


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts: list[tuple[str, bool]] = []
        self.insecure: list[str] = []
        self.http_forms: list[str] = []
        self.csp = ""

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.scripts.append((a["src"], "integrity" in a))
        link = a.get("href") if tag == "link" and "stylesheet" in a.get("rel", "") else a.get("src")
        if link and link.lower().startswith("http://"):
            self.insecure.append(link)
        if tag == "form" and a.get("action", "").lower().startswith("http://"):
            self.http_forms.append(a["action"])
        if tag == "meta" and a.get("http-equiv", "").lower() == "content-security-policy":
            self.csp = a.get("content", "")


def _add(report: Report, rule, severity, title, location, fix, cwe, detail="") -> None:
    report.findings.append(Finding("web", rule, severity, title, location, detail, fix, cwe, confirmed=True))


def _csp_weakness(csp: str) -> str | None:
    """스크립트 삽입을 막지 못하는 정책이면 이유를 돌려준다."""
    rules: dict[str, list[str]] = {}
    for part in csp.split(";"):
        if words := part.lower().split():
            rules.setdefault(words[0], words[1:])
    sources = rules.get("script-src", rules.get("default-src"))
    if sources is None:
        return "script-src나 default-src가 없음"
    guarded = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources)
    if "'unsafe-inline'" in sources and not guarded:
        return "스크립트에 'unsafe-inline' 허용"
    if {"*", "http:", "https:", "data:"} & set(sources) and "'strict-dynamic'" not in sources:
        return "아무 사이트의 스크립트나 허용"
    return None


def _blocks_framing(h: http.client.HTTPMessage, policies: list[str]) -> bool:
    for policy in policies:
        if m := re.search(r"(?i)(?:^|;)\s*frame-ancestors([^;]*)", policy):
            # frame-ancestors가 있으면 브라우저는 X-Frame-Options를 무시한다.
            return not {"*", "http:", "https:"} & set(m.group(1).lower().split())
    return h.get("X-Frame-Options", "").strip().lower() in ("deny", "sameorigin")


def check_headers(page: Response, meta_csp: str, report: Report) -> None:
    h, url = page.headers, page.url
    header_policies = [p for value in h.get_all("Content-Security-Policy") or [] for p in value.split(",") if p.strip()]
    policies = header_policies + ([meta_csp] if meta_csp else [])
    hsts = h.get("Strict-Transport-Security")
    if url.startswith("https:"):
        fix = "Strict-Transport-Security: max-age=31536000 으로 설정하세요."
        m = re.search(r'(?i)(?:^|;)\s*max-age\s*=\s*"?(\d+)', hsts or "")
        if hsts is None:
            _add(report, "hsts", "medium", "HSTS 헤더 없음", url, fix, "CWE-319")
        elif not m or int(m.group(1)) == 0:
            _add(report, "hsts", "medium", "HSTS가 꺼져 있음", url, fix, "CWE-319", hsts[:120])
        elif int(m.group(1)) < HSTS_MIN:
            _add(report, "hsts", "low", "HSTS 유지 기간이 짧음 (180일 미만)", url, fix, "CWE-319", hsts[:120])
    # 정책이 여럿이면 모두 적용되므로 하나라도 튼튼하면 된다.
    weak = [_csp_weakness(p) for p in policies]
    if policies and all(weak):
        _add(report, "csp-weak", "low", "콘텐츠 보안 정책(CSP)이 느슨함", url,
             "script-src에 필요한 출처만 적고, 인라인 스크립트는 nonce나 해시로 허용하세요.", "CWE-693", weak[0])  # fmt: skip
    if not policies:
        _add(report, "csp", "medium", "콘텐츠 보안 정책(CSP) 없음", url,
             "Content-Security-Policy를 추가해 XSS 피해를 줄이세요.", "CWE-693")  # fmt: skip
    if not _blocks_framing(h, header_policies):
        _add(report, "clickjacking", "medium", "클릭재킹 방어 없음", url,
             "X-Frame-Options: DENY 또는 CSP frame-ancestors로 허용할 곳만 적으세요.", "CWE-1021")  # fmt: skip
    if h.get("X-Content-Type-Options", "").lower() != "nosniff":
        _add(report, "nosniff", "low", "X-Content-Type-Options 없음", url,
             "X-Content-Type-Options: nosniff 추가", "CWE-693")  # fmt: skip
    if "Referrer-Policy" not in h:
        _add(report, "referrer", "low", "Referrer-Policy 없음", url,
             "Referrer-Policy: strict-origin-when-cross-origin 추가", "CWE-200")  # fmt: skip
    elif h["Referrer-Policy"].split(",")[-1].strip().lower() in ("unsafe-url", "no-referrer-when-downgrade", ""):
        _add(report, "referrer", "low", "Referrer-Policy가 느슨함", url,
             "strict-origin-when-cross-origin으로 바꾸세요.", "CWE-200", h["Referrer-Policy"][:120])  # fmt: skip
    for name in ("Server", "X-Powered-By", "X-AspNet-Version"):
        value = h.get(name, "")
        if re.search(r"\d+\.\d+", value):
            _add(report, "version-disclosure", "low", f"{name} 헤더가 서버 버전을 노출", url,
                 "버전 표시를 끄고, 해당 버전이 최신인지 확인하세요.", "CWE-200", value[:120])  # fmt: skip
    if h.get("Access-Control-Allow-Origin") == "*" and h.get("Access-Control-Allow-Credentials", "").lower() == "true":
        _add(report, "cors", "medium", "CORS가 모든 출처와 인증 정보를 함께 허용", url,
             "허용할 출처를 명시하세요.", "CWE-942")  # fmt: skip

    for cookie in h.get_all("Set-Cookie") or []:
        name = cookie.split("=", 1)[0].strip()
        flags = {part.strip().split("=")[0].lower() for part in cookie.split(";")[1:]}
        missing = [label for label in ("Secure", "HttpOnly", "SameSite") if label.lower() not in flags]
        if missing:
            session = re.search(r"(?i)sess|auth|token|sid|jwt", name)
            _add(report, "cookie", "medium" if session else "low", f"쿠키 '{name}'에 보호 속성 없음", url,
                 f"{', '.join(missing)} 속성을 추가하세요.", "CWE-614")  # fmt: skip


def detect_tech(page: Response, html: str, report: Report) -> None:
    headers = "\n".join(f"{k}: {v}" for k, v in page.headers.items())
    names = [name for name, head, body in TECH if (head and head.search(headers)) or (body and body.search(html))]
    if names:
        report.checked.append(f"감지된 기술: {', '.join(names)}")
        report.notices.append("서버 쪽 라이브러리 취약점은 밖에서 볼 수 없습니다. 소스 폴더를 'seccheck code'로 점검하세요.")
    if "WordPress" in names:
        report.notices.append("WordPress 본체와 플러그인의 취약점은 DB에 없어 대조하지 못했습니다. 관리자 화면에서 업데이트를 확인하세요.")


def check_https(page: Response, report: Report) -> None:
    parts = urlsplit(page.url)
    if parts.scheme == "http" and _is_local(page.url):
        report.notices.append("내부망 주소라 HTTPS가 없는 것은 문제로 세지 않았습니다. 외부에 공개할 때는 HTTPS를 적용하세요.")
        return
    if parts.scheme == "http":
        _add(report, "no-https", "high", "HTTPS를 쓰지 않음", page.url,
             "HTTPS를 적용하고 HTTP 요청을 HTTPS로 이동시키세요.", "CWE-319")  # fmt: skip
        return
    if parts.port in (None, 443):
        plain = f"http://{parts.hostname}/"
        try:
            r = get(plain)
        except (WebError, urllib.error.URLError):
            report.notices.append("HTTP(80) 주소가 응답하지 않아 HTTPS로 이동하는지는 확인하지 못했습니다.")
        else:
            target = urljoin(plain, r.headers.get("Location") or "")
            if not (300 <= r.status < 400 and target.startswith("https:")):
                _add(report, "no-redirect", "medium", "HTTP 접속이 HTTPS로 이동하지 않음", plain,
                     "HTTP 요청을 HTTPS로 301 이동시키세요.", "CWE-319", f"응답 코드 {r.status}")  # fmt: skip
    if urllib.request.getproxies().get("https") and not urllib.request.proxy_bypass(parts.hostname):
        report.notices.append("프록시를 거치는 환경이라 인증서 만료일은 확인하지 못했습니다.")
        return
    try:
        with socket.create_connection((parts.hostname, parts.port or 443), TIMEOUT) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=parts.hostname) as tls:
                expires = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
    except OSError as exc:
        report.notices.append(f"인증서 만료일을 확인하지 못했습니다: {exc}")
        return
    days = int((expires - time.time()) // 86400)
    if days < 14:
        date = dt.datetime.fromtimestamp(expires, dt.timezone.utc).date()
        _add(report, "cert-expiry", "medium", f"인증서가 {days}일 뒤 만료", page.url,
             "인증서를 갱신하고 자동 갱신을 설정하세요.", "CWE-298", f"만료일 {date}")  # fmt: skip


def find_libraries(page: Response, parsed: _Page, report: Report, seen: dict[str, str]) -> dict[deps.Package, list[str]]:
    found: dict[deps.Package, list[str]] = {}
    unknown, fetched = 0, 0
    for src, has_integrity in parsed.scripts:
        url = urljoin(page.url, src)
        if urlsplit(url).scheme not in ("http", "https"):
            continue
        external = _site(url) != _site(page.url)
        package = deps.package_from_script_url(url)
        if external and package and not has_integrity:
            _add(report, "sri", "low", "외부 스크립트에 무결성(SRI) 검증 없음", url,
                 'integrity="sha384-..." 속성을 추가하세요.', "CWE-353")  # fmt: skip
        if not package and not external and (url in seen or fetched < MAX_SCRIPTS):
            if url not in seen:
                fetched += 1
                time.sleep(DELAY)
                try:
                    seen[url] = get(url).body[:20000].decode("utf-8", "replace")
                except (WebError, urllib.error.URLError):
                    seen[url] = ""
            head = seen[url]
            for name, banner in BANNERS:
                if m := banner.search(head):
                    package = deps.Package("npm", name, m.group(1))
                    break
        if package:
            found.setdefault(package, []).append(url)
        else:
            unknown += 1
    if unknown:
        report.notices.append(f"스크립트 {unknown}개는 라이브러리 버전을 알 수 없어 대조하지 못했습니다.")
    return found


def check_exposed(page: Response, report: Report) -> None:
    verified = 0
    for path, signature, severity, label in EXPOSED:
        time.sleep(DELAY)
        url = urljoin(page.url, path)
        try:
            r = get(url)
        except (WebError, urllib.error.URLError) as exc:
            report.errors.append(f"{path} 노출 여부를 확인하지 못했습니다: {exc}")
            continue
        if r.status == 429 or r.status >= 500:
            report.errors.append(f"{path} 노출 여부를 확인하지 못했습니다: 서버가 오류 {r.status}를 돌려줌")
            continue
        verified += 1
        # 없는 경로에도 200을 주는 서버가 있어 본문 형식까지 확인한다. 본문은 저장하지 않는다.
        if r.status == 200 and signature.search(r.body[:20000]):
            _add(report, "exposed-file", severity, f"{label} 공개 노출", url,
                 "접근을 차단하고, 담긴 비밀키를 모두 교체하세요.", "CWE-538")  # fmt: skip
    failed = len(EXPOSED) - verified
    tail = f" ({failed}개는 확인 실패)" if failed else ""
    report.checked.append(f"민감한 경로 {len(EXPOSED)}개 중 {verified}개의 노출 여부 확인{tail}")


def scan_many(sites: list[tuple[str, list[str]]], db_path: Path, owned: bool = False) -> list[Report]:
    """[(주소, 추가 화면 경로)]를 동시에 점검한다. 한 곳이 실패해도 나머지는 계속한다."""
    merged: dict[str, list[str]] = {}
    for url, paths in sites:
        merged.setdefault(url, []).extend(paths)

    def one(site: tuple[str, list[str]]) -> Report:
        try:
            return scan(site[0], db_path, owned, site[1])
        except WebError as exc:
            return Report(target=site[0], errors=[str(exc)])

    with ThreadPoolExecutor(max_workers=MAX_SITES_AT_ONCE) as pool:
        return list(pool.map(one, merged.items()))


def check_page(page: Response, report: Report, seen: dict[str, str]) -> dict[deps.Package, list[str]]:
    """화면 하나를 점검하고 찾은 라이브러리를 돌려준다."""
    if page.status >= 400:
        report.errors.append(f"{page.url}: 오류 {page.status}를 돌려줘 결과가 실제 화면과 다를 수 있습니다.")
    parsed = _Page()
    html = page.body.decode("utf-8", "replace")
    parsed.feed(html)
    detect_tech(page, html, report)
    check_headers(page, parsed.csp, report)
    if page.url.startswith("https:") and parsed.insecure:
        _add(report, "mixed-content", "medium", f"HTTP로 불러오는 자원 {len(parsed.insecure)}개", page.url,
             "https:// 주소로 바꾸세요.", "CWE-319", parsed.insecure[0][:160])  # fmt: skip
    for action in parsed.http_forms:
        if _is_local(action):
            continue
        _add(report, "insecure-form", "high", "폼이 HTTP로 전송됨", page.url,
             "action 주소를 https://로 바꾸세요.", "CWE-319", action[:160])  # fmt: skip
    return find_libraries(page, parsed, report, seen)


def _merge_pages(findings: list[Finding]) -> list[Finding]:
    """여러 화면에서 똑같이 나온 문제는 위치만 모아 하나로 합친다."""
    merged: dict[tuple, Finding] = {}
    for f in findings:
        first = merged.setdefault((f.rule, f.severity, f.title, f.detail, f.fix), f)
        if f.location not in first.location.split(", "):
            first.location += f", {f.location}"
    return list(merged.values())


def scan(url: str, db_path: Path, owned: bool = False, paths: list[str] | tuple[str, ...] = ()) -> Report:
    if "://" not in url:
        url = f"https://{url}"
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise WebError("http:// 또는 https:// 주소를 입력하세요.")
    if parts.username or parts.password:
        raise WebError("주소에 아이디나 비밀번호를 넣지 마세요.")
    report = Report(target=url)
    try:
        main = fetch_page(url)
    except urllib.error.URLError as exc:
        _add(report, "bad-certificate", "high", "TLS 인증서를 신뢰할 수 없음", url,
             "유효한 인증서로 교체하세요.", "CWE-295", str(exc.reason)[:200])  # fmt: skip
        report.errors.append("인증서 오류로 나머지 웹 점검을 진행하지 못했습니다.")
        return report

    pages = [main]
    for path in dict.fromkeys(paths):
        time.sleep(DELAY)
        # 앞의 /를 하나로 맞춰 '//다른사이트'가 다른 주소로 풀리지 않게 한다.
        page_url = urljoin(main.url, "/" + path.lstrip("/"))
        try:
            page = fetch_page(page_url)
        except (WebError, urllib.error.URLError) as exc:
            report.errors.append(f"{path} 화면을 점검하지 못했습니다: {exc}")
            continue
        if page.url in [p.url for p in pages]:
            report.notices.append(f"{path}는 {page.url}로 이동해 따로 점검하지 않았습니다.")
            continue
        if page.url != page_url:
            report.notices.append(f"{path}는 {page.url}로 이동해 그 화면을 점검했습니다.")
        pages.append(page)

    found: dict[deps.Package, list[str]] = {}
    seen: dict[str, str] = {}
    for page in pages:
        for package, places in check_page(page, report, seen).items():
            found.setdefault(package, []).extend(places)
    check_https(main, report)
    report.checked.append(f"화면 {len(pages)}개의 보안 헤더, 쿠키, HTTPS 설정, 페이지 구조")
    deps.check(found, db_path, report)
    if owned:
        check_exposed(main, report)
    else:
        report.notices.append("노출 파일(.env, .git 등) 확인은 본인 사이트일 때 --owned를 붙여 실행하세요.")
    report.findings = _merge_pages(report.findings)
    report.checked = list(dict.fromkeys(report.checked))
    report.notices = list(dict.fromkeys(report.notices))
    report.sort()
    return report
