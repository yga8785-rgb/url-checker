"""URL-checker 서버 검사: POST /api/check  {"url": "..."}

DNS(연결 IP), TLS(인증서 유무·만료일·도메인 일치), 리다이렉트(횟수·경로·최종 주소)를 검사한다.
사용자가 입력한 주소로 서버가 직접 접속하므로, 내부 주소 접속 차단(SSRF 방어)을 지킨다.
  - 접속 전에 도메인을 IP로 바꾸고, 공인 IP가 아니면(localhost, 사설 IP 등) 접속하지 않는다.
  - 검사를 통과한 IP로만 접속한다(DNS를 다시 묻지 않음 → DNS 리바인딩 방지).
  - 80, 443 포트만 허용하고, 리다이렉트 단계마다 같은 검사를 다시 한다.
"""
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
from urllib.parse import urljoin, urlsplit

try:
    import certifi
    CAFILE = certifi.where()
except ImportError:  # 로컬 테스트용
    CAFILE = None

CONNECT_TIMEOUT = 3      # 연결 1번당 최대 3초
TOTAL_BUDGET = 8         # 전체 최대 8초
MAX_REDIRECTS = 5
ALLOWED_PORTS = {80, 443}
UA = "Mozilla/5.0 (compatible; URL-checker/1.0)"


class Blocked(Exception):
    """내부 주소나 허용되지 않은 포트라서 접속하지 않음"""


def validate_input(raw):
    if not isinstance(raw, str):
        return None, "주소를 입력해주세요."
    raw = raw.strip()
    if not raw:
        return None, "주소를 입력해주세요."
    if len(raw) > 200:
        return None, "주소는 200자 이하로 입력해주세요."
    if not re.match(r"^https?://", raw, re.I):
        return None, "http:// 또는 https://로 시작하는 주소를 입력해주세요."
    try:
        parts = urlsplit(raw)
        if not parts.hostname:
            raise ValueError
        parts.port  # 포트가 이상하면 여기서 ValueError
    except ValueError:
        return None, "주소 형식이 올바르지 않아요. 다시 확인해주세요."
    return raw, None


def is_public(ip_text):
    ip = ipaddress.ip_address(ip_text.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def resolve(host, port):
    """도메인을 IP 목록으로 바꾼다. 실패하면 빈 목록."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips


def safe_target(url):
    """접속해도 되는 (scheme, host, port, ip, path)를 돌려준다. 아니면 Blocked."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise Blocked("http/https가 아닌 주소")
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    if port not in ALLOWED_PORTS:
        raise Blocked("허용되지 않은 포트")
    ips = resolve(host, port)
    if not ips:
        raise ConnectionError("DNS 응답 없음")
    # 하나라도 내부 주소면 접속하지 않음
    if not all(is_public(ip) for ip in ips):
        raise Blocked("내부 주소")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return scheme, host, port, ips[0], path


def open_socket(ip, port, timeout):
    return socket.create_connection((ip, port), timeout=timeout)


# ---------- DNS ----------
def check_dns(host):
    ips = resolve(host, 443)
    return {"ok": True, "resolved": bool(ips), "ips": ips[:6],
            "internal": any(not is_public(ip) for ip in ips)}


# ---------- TLS ----------
def check_tls(url, deadline):
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        return {"ok": True, "checked": False}
    try:
        scheme, host, port, ip, _ = safe_target(url)
    except Blocked as e:
        return {"ok": False, "error": "blocked", "reason": str(e)}
    except ConnectionError:
        return {"ok": False, "error": "dns"}

    ctx = ssl.create_default_context(cafile=CAFILE)
    timeout = max(0.5, min(CONNECT_TIMEOUT, deadline - time.time()))
    result = {"ok": True, "checked": True, "cert": False, "expired": False,
              "hostnameMatch": None, "expires": None}
    try:
        with open_socket(ip, port, timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
        result["cert"] = True
        result["hostnameMatch"] = True
        not_after = cert.get("notAfter")
        if not_after:
            exp = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
            result["expires"] = exp.strftime("%Y-%m-%d")
            result["expired"] = exp < datetime.now(timezone.utc)
    except ssl.SSLCertVerificationError as e:
        code = getattr(e, "verify_code", None)
        if code == 62:      # 인증서 도메인 불일치
            result.update(cert=True, hostnameMatch=False)
        elif code == 10:    # 인증서 만료
            result.update(cert=True, expired=True)
        else:               # 믿을 수 없는 인증서 (자체 서명 등)
            result.update(cert=False)
        result["detail"] = getattr(e, "verify_message", "") or str(e)
    except ssl.SSLError as e:
        result.update(cert=False, detail=str(e))
    except (socket.timeout, TimeoutError):
        return {"ok": False, "error": "timeout"}
    except OSError as e:
        return {"ok": False, "error": "connect", "reason": str(e)}
    return result


# ---------- 리다이렉트 ----------
def fetch_head(url, deadline):
    """주소 하나에 요청을 보내고 (상태 코드, Location)만 읽는다. 본문은 받지 않는다."""
    scheme, host, port, ip, path = safe_target(url)
    timeout = max(0.5, min(CONNECT_TIMEOUT, deadline - time.time()))
    sock = open_socket(ip, port, timeout)
    try:
        if scheme == "https":
            # 리다이렉트 추적은 인증서가 나빠도 계속 따라가야 하므로 검증하지 않음 (인증서는 TLS 항목에서 따로 검사)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock  # 이미 검사한 IP로 연결된 소켓 사용
        default_port = 443 if scheme == "https" else 80
        host_header = host if port == default_port else f"{host}:{port}"
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host_header)
        conn.putheader("User-Agent", UA)
        conn.putheader("Accept", "text/html,*/*")
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, resp.getheader("Location")
    finally:
        try:
            sock.close()
        except OSError:
            pass


def check_redirect(url, deadline):
    chain = []
    current = url
    try:
        for _ in range(MAX_REDIRECTS + 1):
            if time.time() > deadline:
                raise TimeoutError
            status, location = fetch_head(current, deadline)
            chain.append({"url": current, "status": status})
            if status in (301, 302, 303, 307, 308) and location:
                nxt = urljoin(current, location.strip())
                if len(chain) > MAX_REDIRECTS:
                    break
                current = nxt
                continue
            break
    except Blocked as e:
        if not chain:
            return {"ok": False, "error": "blocked", "reason": str(e)}
        # 중간에 내부 주소로 보내려고 하면 거기서 멈추고 기록
        chain.append({"url": current, "status": None, "blocked": True})
    except ConnectionError:
        if not chain:
            return {"ok": False, "error": "dns"}
        chain.append({"url": current, "status": None})
    except (socket.timeout, TimeoutError):
        if not chain:
            return {"ok": False, "error": "timeout"}
    except (OSError, http.client.HTTPException, ssl.SSLError) as e:
        if not chain:
            return {"ok": False, "error": "connect", "reason": str(e)}
    return {"ok": True, "count": len(chain) - 1, "chain": chain, "final": chain[-1]["url"]}


def check(raw):
    url, err = validate_input(raw)
    if err:
        return 400, {"error": err}
    deadline = time.time() + TOTAL_BUDGET
    host = (urlsplit(url).hostname or "").lower()
    dns = check_dns(host)
    if not dns["resolved"]:
        fail = {"ok": False, "error": "dns"}
        return 200, {"dns": dns, "tls": fail, "redirect": fail}
    return 200, {"dns": dns, "tls": check_tls(url, deadline), "redirect": check_redirect(url, deadline)}


class handler(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 4096)
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self._send(400, {"error": "요청 형식이 올바르지 않아요."})
        try:
            code, result = check(body.get("url"))
        except Exception:  # 예상 못 한 오류도 화면이 멈추지 않게
            code, result = 500, {"error": "서버 검사 중 오류가 났어요."}
        self._send(code, result)

    def do_GET(self):
        self._send(405, {"error": "POST로 요청해주세요."})
