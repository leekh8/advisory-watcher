"""
advisory-watcher GitHub Issue 알림. 메일 Secrets 없이 Actions 안에서 바로 쓰는 채널.

켜는 조건은 두 환경 변수가 다 있을 때뿐이다.
    ADVISORY_ISSUE_REPO=owner/repo   # 이슈를 올릴 저장소. 명시해야 켜진다
    GITHUB_TOKEN=...                 # Actions 는 기본 토큰을 넣어 준다(issues: write 필요)

GITHUB_TOKEN 만 보고 켜지 않는 이유: 로컬 셸에 토큰이 있는 사람이 손으로 돌렸다가
남의 저장소나 엉뚱한 저장소에 이슈가 생기는 일을 막는다.

RSS 제목과 링크는 바깥에서 온 값이다. 이슈 본문은 마크다운으로 렌더링되므로
그대로 넣으면 제목 하나로 표가 깨지거나, @멘션으로 남을 호출하거나,
javascript: 같은 링크가 걸린다. 그래서 _md_text, _safe_url 을 거친다.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
HTTP_TIMEOUT = 20
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")

# GitHub 이슈 본문 상한은 65,536자다. 여유를 두고 자른다.
BODY_LIMIT = 60_000
TITLE_MAX = 200
URL_MAX = 500

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_MD_SPECIAL_RE = re.compile(r"([\\`*_{}\[\]()<>#+!|~])")


def _config() -> tuple[str, str] | None:
    repo = (os.environ.get("ADVISORY_ISSUE_REPO") or "").strip()
    token = (os.environ.get("GITHUB_TOKEN") or "").strip()
    if not repo or not token:
        return None
    return repo, token


def issue_status() -> str:
    """이슈 채널 설정 상태를 한 줄로. mail_status() 와 같은 역할."""
    repo = (os.environ.get("ADVISORY_ISSUE_REPO") or "").strip()
    token = (os.environ.get("GITHUB_TOKEN") or "").strip()
    if not repo and not token:
        return "꺼짐 (ADVISORY_ISSUE_REPO, GITHUB_TOKEN 없음)"
    if not repo:
        return "꺼짐 (ADVISORY_ISSUE_REPO 없음)"
    if not token:
        return "꺼짐 (GITHUB_TOKEN 없음)"
    if not REPO_RE.match(repo):
        return f"설정 오류 (ADVISORY_ISSUE_REPO 형식이 owner/repo 가 아님: {repo[:60]!r})"
    return f"설정됨 ({repo})"


def _md_text(s: str, limit: int = TITLE_MAX) -> str:
    """바깥에서 온 문자열을 마크다운 한 칸에 안전하게 넣는다.

    제어문자와 줄바꿈을 공백으로 바꾸고(표 행이 끊기지 않게), 마크다운 문법 문자를
    역슬래시로 막고, @ 뒤에 폭 없는 공백을 넣어 멘션 알림이 나가지 않게 한다."""
    s = _CTRL_RE.sub(" ", s or "").strip()
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    s = _MD_SPECIAL_RE.sub(r"\\\1", s)
    # 제목 안의 URL 이 GFM 자동 링크가 되지 않게 폭 없는 공백을 넣는다
    s = s.replace("://", ":​//").replace("www.", "www​.")
    return s.replace("@", "@​")


def _safe_url(url: str) -> str | None:
    """http(s) 링크만 통과시킨다. 그 밖의 scheme 은 링크를 걸지 않는다."""
    url = _CTRL_RE.sub("", (url or "").strip())
    if not url or len(url) > URL_MAX:
        return None
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    # 사용자 정보(user@host)가 든 링크는 보이는 호스트와 가는 호스트가 다르다. 걸지 않는다.
    if "@" in parts.netloc:
        return None
    # 마크다운 링크 문법을 깨는 문자는 퍼센트 인코딩한다.
    url = urllib.parse.quote(url, safe=":/?#!$&'*+,;=%-._~[]")
    # GFM 은 링크 주소 안의 &commat; 같은 문자 참조를 풀어 쓴다. 검사한 호스트와
    # 클릭되는 호스트가 달라질 수 있어 & 를 역슬래시로 막는다(codex 검토 12-08).
    return url.replace("&", r"\&")


def render_rows(rows) -> list[str]:
    """권고문 행을 마크다운 표 행으로. Job Summary 에서도 쓴다."""
    lines = []
    for r in rows:
        title = _md_text(r["title"])
        url = _safe_url(r["url"])
        cell = f"[{title}]({url})" if url else f"{title} (링크 없음)"
        cves = _md_text(r["cves"] or "", limit=300)
        published = _md_text(r["published"] or "", limit=60)
        lines.append(f"| {_md_text(r['source'], 30)} | {cell} | {cves} | {published} |")
    return lines


TABLE_HEAD = ["| 출처 | 제목 | CVE | 게시일 |", "|---|---|---|---|"]


def build_chunks(rows) -> list[tuple[str, list]]:
    """본문 상한을 넘지 않게 표를 여러 개로 나눈다. 한 행도 버리지 않는다.

    (본문, 그 본문에 들어간 행) 묶음을 돌려준다. 묶음별로 큐에서 빼기 위해서다."""
    chunks: list[tuple[str, list]] = []
    head_size = sum(len(x) + 1 for x in TABLE_HEAD)
    cur, cur_rows, size = list(TABLE_HEAD), [], head_size
    for r, line in zip(rows, render_rows(rows)):
        if size + len(line) + 1 > BODY_LIMIT and cur_rows:
            chunks.append(("\n".join(cur), cur_rows))
            cur, cur_rows, size = list(TABLE_HEAD), [], head_size
        cur.append(line)
        cur_rows.append(r)
        size += len(line) + 1
    if cur_rows:
        chunks.append(("\n".join(cur), cur_rows))
    return chunks


def build_bodies(rows) -> list[str]:
    return [body for body, _ in build_chunks(rows)]


def _post_issue(repo: str, token: str, title: str, body: str) -> int:
    data = json.dumps({"title": title, "body": body}).encode("utf-8")
    req = urllib.request.Request(
        f"{API}/repos/{repo}/issues", data=data, method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
            "User-Agent": "advisory-watcher",
        })
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as res:
        number = json.loads(res.read().decode("utf-8")).get("number")
    # 200 이어도 이슈 번호가 없으면 만들어졌다고 볼 근거가 없다
    if not isinstance(number, int) or number <= 0:
        raise ValueError("응답에 이슈 번호가 없다")
    return number


def send_issue(rows, on_delivered=None):
    """미발송 권고문을 GitHub 이슈로 올린다. 반환값은 send_new_advisories 와 같다.

      None  = 채널 꺼짐
      True  = 모든 이슈 생성 성공
      False = 켜져 있으나 실패. 일부만 올라갔으면 올라간 묶음은 on_delivered 로
              먼저 알려 큐에서 빠지고, 못 올라간 묶음만 다음 회차로 남는다
    """
    cfg = _config()
    if cfg is None:
        return None
    repo, token = cfg
    if not REPO_RE.match(repo):
        print(f"[issue] {issue_status()}")
        return False
    chunks = build_chunks(rows)
    try:
        for i, (body, part) in enumerate(chunks, 1):
            suffix = f" ({i}/{len(chunks)})" if len(chunks) > 1 else ""
            number = _post_issue(repo, token, f"신규 보안 권고문 {len(part)}건{suffix}", body)
            print(f"[issue] #{number} 생성{suffix}")
            if on_delivered is not None:
                on_delivered(part)
        return True
    except urllib.error.HTTPError as e:
        # 응답 본문은 찍지 않는다. 토큰 범위 같은 설정 정보가 공개 로그에 남을 수 있다.
        print(f"[issue] 생성 실패: HTTP {e.code}")
        return False
    except Exception as e:  # 네트워크, JSON
        print(f"[issue] 생성 실패: {type(e).__name__}")
        return False
