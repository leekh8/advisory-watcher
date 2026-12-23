"""
advisory-watcher 메일 알림 — Gmail SMTP (STARTTLS 587), plain+HTML 듀얼.

설정은 프로젝트 루트 .env 파일:
    GMAIL_USER=you@gmail.com
    GMAIL_APP_PASSWORD=xxxxxxxxxxxxxxxx   # Google 계정 > 앱 비밀번호
    MAIL_TO=you@gmail.com                 # 콤마 구분 다중 수신 가능
"""
from __future__ import annotations

import html
import re
import smtplib
import ssl
import urllib.parse
from email.message import EmailMessage
from pathlib import Path

ENV_PATH = Path(__file__).parent / ".env"


def _load_env() -> dict:
    env = {}
    if ENV_PATH.exists():
        for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                # 값 내부의 '#'은 보존(암호에 포함 가능) — ' #'(공백+해시)만 줄 끝 주석으로 절단
                v = re.split(r"\s+#", v, maxsplit=1)[0].strip()
                env[k.strip()] = v
    return env


def mail_status() -> str:
    """메일 설정 상태를 사람이 읽는 한 줄로. 미설정의 원인을 구분한다.

    파일이 아예 없는 것과 파일은 있는데 값이 빈 것은 조치가 다르다. 둘 다 None으로
    뭉뚱그리면 로그에 틀린 진단이 남는다. 실제로 CI 로그 10일치에 ".env 없음"이 찍혀
    있었지만, 워크플로우는 매번 .env를 만들고 있었고 비어 있던 건 Secrets 쪽이었다.
    """
    if not ENV_PATH.exists():
        return f"{ENV_PATH.name} 파일 없음"
    env = _load_env()
    missing = [k for k in ("GMAIL_USER", "GMAIL_APP_PASSWORD")
               if not (env.get(k) or "").strip()]
    if missing:
        return f"{ENV_PATH.name}는 있으나 값이 빔: " + ", ".join(missing)
    return "설정됨"


def _href(url: str) -> str | None:
    """메일 HTML 에 링크로 걸 주소. http(s) 이고 사용자 정보가 없는 것만."""
    url = (url or "").strip()
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc or "@" in parts.netloc:
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in url):
        return None
    return url


def _build(rows, user: str, to: str) -> EmailMessage:
    from notify_github import _field, _tag_summary
    msg = EmailMessage()
    msg["Subject"] = f"[advisory-watcher] 신규 보안 권고문 {len(rows)}건{_tag_summary(rows)}"
    msg["From"] = user
    msg["To"] = to

    plain_lines = []
    html_rows = []
    for r in rows:
        cve = f" [{r['cves']}]" if r["cves"] else ""
        tags = _field(r, "tags") or []
        mark = "".join(f"[{t}] " for t in tags)
        href = _href(r["url"])
        plain_lines.append(f"- ({r['source']}) {mark}{r['title']}{cve}\n  {href or '(링크 없음)'}")
        title = html.escape(r["title"])
        # 피드 링크는 바깥 값이다. javascript: 같은 주소는 링크로 걸지 않는다
        link = f"<a href='{html.escape(href, quote=True)}'>{title}</a>" if href else title
        badge = "".join(f"<b style='color:#b91c1c'>[{html.escape(t)}]</b> " for t in tags)
        html_rows.append(
            "<tr>"
            f"<td style='padding:6px 10px;white-space:nowrap'><b>{html.escape(r['source'])}</b></td>"
            f"<td style='padding:6px 10px'>{badge}{link}"
            + (f"<br><small>{html.escape(r['cves'])}</small>" if r["cves"] else "")
            + "</td>"
            f"<td style='padding:6px 10px;white-space:nowrap'>{html.escape(r['published'] or '')}</td>"
            "</tr>")

    msg.set_content("신규 보안 권고문 {}건\n\n{}".format(len(rows), "\n".join(plain_lines)))
    msg.add_alternative(f"""\
<html><body style="font-family:'Segoe UI','Malgun Gothic',sans-serif">
<h3>신규 보안 권고문 {len(rows)}건</h3>
<table style="border-collapse:collapse;font-size:14px" border="1" bordercolor="#ddd">
<tr style="background:#f1f5f9"><th style="padding:6px 10px">출처</th>
<th style="padding:6px 10px">제목</th><th style="padding:6px 10px">게시일</th></tr>
{''.join(html_rows)}
</table>
<p style="color:#888;font-size:12px">advisory-watcher: KISA 보호나라, Fortinet PSIRT, CISA KEV 수집기</p>
</body></html>""", subtype="html")
    return msg


def send_new_advisories(rows):
    """신규 권고문 알림 발송.

    반환값 3-state (호출부가 exit code를 정하도록 미설정과 실패를 구분):
      None  = 메일 설정 없음. 원인은 mail_status()로 구분한다.
              무인 실행에서는 오류다(호출부의 --require-mail 참고).
      True  = 발송 성공
      False = 설정됐으나 발송 실패 — 모니터링이 잡아야 할 오류
    """
    env = _load_env()
    user = env.get("GMAIL_USER")
    # Gmail 앱 비밀번호는 표시 형식 'xxxx xxxx xxxx xxxx'로 붙여넣어도 동작하도록 공백 제거
    password = (env.get("GMAIL_APP_PASSWORD") or "").replace(" ", "")
    to = env.get("MAIL_TO") or user
    if not user or not password:
        return None
    try:
        msg = _build(rows, user, to)
        ctx = ssl.create_default_context()
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=30) as s:
            s.ehlo()
            s.starttls(context=ctx)
            s.ehlo()
            s.login(user, password)
            s.send_message(msg)
        return True
    except Exception as e:
        # 예외 문구는 찍지 않는다. 수신 거부 오류 등에 주소가 들어 있어 공개 로그에 남는다
        code = getattr(e, "smtp_code", None)
        print(f"[mail] 발송 실패: {type(e).__name__}" + (f" (SMTP {code})" if code else ""))
        return False
