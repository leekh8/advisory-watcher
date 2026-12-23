"""
advisory-watcher: KISA 보호나라, Fortinet PSIRT, CISA KEV 보안 권고문 수집기.

표준 라이브러리만 사용(의존성 0). RSS를 정기 fetch해서 새 권고문만
SQLite에 적재하고 알림(메일, GitHub 이슈, 콘솔)을 보낸다.

사용:
    python watcher.py            # 스캔 + 미발송 전부 알림
    python watcher.py --no-mail  # 스캔만 (알림 생략)
    python watcher.py --list 10  # 최근 수집분 조회
    python watcher.py --pending  # 아직 못 보낸 권고문 조회
    python watcher.py --require-notify  # 무인 실행. 켜진 알림 채널이 없으면 오류
    python watcher.py --seed     # 진짜 첫 실행. 알림 없이 적재만
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import xml.parsers.expat
from pathlib import Path

BASE_DIR = Path(__file__).parent
DB_PATH = BASE_DIR / "data" / "advisories.db"

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) advisory-watcher/0.1"
HTTP_TIMEOUT = 20
HTTP_RETRIES = 3
HTTP_BACKOFF = 5  # 초 — 선형 백오프 (5s, 10s)
# 실측 2026-12-08: KISA 4,442 바이트, Fortinet 50,791 바이트. 100배 여유를 둔다.
MAX_FEED_BYTES = 5 * 1024 * 1024

# 전각 숫자로 중복 제거를 피하지 않게 ASCII. 앞뒤 경계를 둬서 8자리 번호를 7자리로 잘라 읽지 않는다
# (잘린 번호가 KEV 목록에 있으면 다른 취약점에 KEV 등재 표시가 붙는다. codex 검토 12-23)
CVE_RE = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,7}(?![A-Za-z0-9])", re.ASCII | re.IGNORECASE)
FG_IR_RE = re.compile(r"FG-IR-\d{2}-\d+")


def _fortinet_id(item: dict) -> str:
    # 링크 어디에 있든 FG-IR-YY-NNN 패턴을 앵커링 — 쿼리스트링·경로 변화에 견고
    m = FG_IR_RE.search(item.get("link", ""))
    return m.group(0) if m else ""


# 소스 정의: fetch할 RSS와, 항목에서 고유 ID를 뽑는 방법
SOURCES = {
    "KISA": {
        "name": "KISA 보호나라 보안공지",
        "rss": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133",
        # 고유 ID = 게시글 링크의 nttId 파라미터
        "entry_id": lambda item: _query_param(item.get("link", ""), "nttId"),
    },
    "FORTINET": {
        "name": "Fortinet PSIRT (IR Advisories)",
        "rss": "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
        # 고유 ID = 링크 내 FG-IR-YY-NNN (정규식 앵커링)
        "entry_id": _fortinet_id,
    },
    "KEV": {
        "name": "CISA Known Exploited Vulnerabilities",
        # 공식 피드. 실제 공격에 쓰인 것이 확인된 CVE 목록(JSON, RSS 아님)
        "rss": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        # 두 번째 인자는 KEV 전체 CVE 를 모으는 set. 다른 소스의 CVE 가 KEV 에 있는지 표시할 때 쓴다
        "parse": lambda raw, catalog: parse_kev(raw, catalog=catalog),
        "entry_id": lambda item: item.get("cve", ""),
    },
}

# KEV 는 전체 목록(2026-12-08 실측 1,815건, 1.9MB)을 매번 준다. 그대로 넣으면 첫 회차에
# 1,815건이 큐에 쌓여 이슈가 열흘 가까이 나뉘어 나간다. 최근 추가분만 본다.
# 예약이 이 기간보다 오래 멈추면 그 사이 추가분은 놓친다(RSS 소스의 노출 개수 제한과 같은 성격).
KEV_WINDOW_DAYS = 14
KEV_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.ASCII)


# ---------------------------------------------------------------- HTTP

def fetch(url: str) -> bytes | None:
    """RSS 원본 바이트를 가져온다. 404=None, 4xx=즉시 예외, 5xx/네트워크=재시도.

    디코딩하지 않고 bytes를 반환 — XML 선언의 인코딩(euc-kr/utf-8 등)을
    파서가 직접 처리하도록 위임(관공서 피드 인코딩 변동에 견고)."""
    last: Exception | None = None
    for attempt in range(1, HTTP_RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as res:
                # 상한을 두고 읽는다. 피드가 비정상적으로 커지면 메모리를 다 먹기 전에 끊는다.
                data = res.read(MAX_FEED_BYTES + 1)
                if len(data) > MAX_FEED_BYTES:
                    raise ValueError(f"피드가 {MAX_FEED_BYTES} 바이트를 넘는다 (비정상 응답?)")
                return data
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if not (500 <= e.code < 600):
                raise  # 그 외 4xx는 설정 오류 — 즉시 표면화
            last = e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last = e  # 네트워크성 → 재시도
        if attempt < HTTP_RETRIES:
            time.sleep(HTTP_BACKOFF * attempt)
    raise last  # type: ignore[misc]


def _query_param(url: str, key: str) -> str:
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(url.strip()).query)
    values = qs.get(key, [])
    return values[0] if values else ""


# ---------------------------------------------------------------- RSS 파싱

def _to_text(data) -> str:
    """bytes를 str로 디코딩. 선언 인코딩 우선 → utf-8 → cp949(euc-kr) 폴백.

    expat는 euc-kr 등 멀티바이트 인코딩 bytes를 직접 못 읽으므로(ValueError),
    우리가 먼저 디코딩해 str로 넘긴다(ET는 str이면 선언 charset을 무시)."""
    if isinstance(data, str):
        return data
    encs = []
    m = re.search(rb'encoding=["\']([\w-]+)["\']', data[:200])
    if m:
        encs.append(m.group(1).decode("ascii", "ignore"))
    encs += ["utf-8-sig", "cp949"]
    for enc in encs:
        try:
            return data.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("utf-8", errors="replace")


def _reject_declarations(text: str) -> None:
    """DOCTYPE 이나 ENTITY 선언이 있으면 ValueError. expat 으로 한 번 훑는다."""
    def reject(*_a):
        raise ValueError("피드에 DOCTYPE 또는 ENTITY 선언이 있다 (거절)")

    p = xml.parsers.expat.ParserCreate()
    p.StartDoctypeDeclHandler = reject
    p.EntityDeclHandler = reject
    try:
        p.Parse(text, True)
    except xml.parsers.expat.ExpatError as e:
        raise ValueError(f"XML 파싱 실패: {e}") from None


def parse_rss(xml_data) -> list[dict]:
    """RSS 2.0 → [{title, link, pubDate, description}] (공백 정돈).

    입력은 bytes(권장, 선언 인코딩 자동 폴백) 또는 str. <channel>이 없으면
    ValueError — Atom 전환·구조 변경을 조용히 삼키지 않고 오류로 표면화한다."""
    text = _to_text(xml_data)
    # 피드는 바깥에서 온다. 엔티티 선언은 RSS 에 필요 없고, 있으면 엔티티 확장 공격
    # (billion laughs)의 재료다. 파서의 방어에 기대지 않고 들어오기 전에 거절한다.
    # 실측 2026-12-08: 두 소스 모두 DOCTYPE, ENTITY 0건.
    #
    # 문자열 검색이 아니라 파서가 선언을 만났는지로 판정한다. 문자열 검색은
    # BOM 없는 UTF-16 피드(글자 사이 NUL)에서 놓치고, CDATA 안의 예시 문자열에는
    # 잘못 걸린다(codex 검토 12-08).
    _reject_declarations(text)
    root = ET.fromstring(text)
    channel = root.find("channel")
    if channel is None:
        raise ValueError(f"RSS <channel> 없음 (Atom 피드/구조 변경? root=<{root.tag}>)")
    entries = []
    for item in channel.findall("item"):
        entries.append({
            "title": (item.findtext("title") or "").strip(),
            "link": (item.findtext("link") or "").strip(),
            "pubDate": (item.findtext("pubDate") or "").strip(),
            "description": (item.findtext("description") or "").strip(),
        })
    # 두 RSS 소스는 늘 최근 항목을 정해진 수만큼 보여 준다(KISA 10, Fortinet 50).
    # 0건은 "새 글 없음"이 아니라 피드 이상이다. 조용히 넘기면 수집이 멈춘 것이 안 보인다.
    if not entries:
        raise ValueError("RSS <item> 0건 (피드 이상?)")
    return entries


def parse_kev(raw, today: datetime.date | None = None,
              catalog: set | None = None) -> list[dict]:
    """CISA KEV JSON → parse_rss 와 같은 모양의 항목 목록. 최근 KEV_WINDOW_DAYS 일 추가분만.

    구조가 바뀌면(vulnerabilities 배열 없음) ValueError 로 드러낸다. 항목 하나가 이상하면
    그 항목만 건너뛴다(cve 가 비면 scan 이 skipped 로 센다).

    catalog 를 주면 기간과 상관없이 목록 전체의 CVE 를 담는다. 끝까지 파싱한 뒤에만
    채우므로 중간에 실패하면 비어 있다."""
    data = json.loads(_to_text(raw))
    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulns, list):
        raise ValueError("KEV JSON 에 vulnerabilities 배열이 없다 (구조 변경?)")
    # 목록이 비면 정상일 수 없다(2026-12-08 실측 1,815건). 조용히 0건으로 넘기지 않는다.
    if not vulns:
        raise ValueError("KEV vulnerabilities 배열이 비어 있다 (피드 이상?)")
    # 실행 환경의 시간대와 상관없이 같은 결과가 나오게 UTC 날짜로 센다.
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    since = today - datetime.timedelta(days=KEV_WINDOW_DAYS - 1)  # 오늘 포함 14일
    until = today + datetime.timedelta(days=1)  # 미국 시각 기준 날짜가 하루 앞설 수 있다
    entries = []
    seen: set[str] = set()
    dated = 0
    for v in vulns:
        if not isinstance(v, dict):
            continue
        cid = str(v.get("cveID", "")).strip()
        if KEV_CVE_RE.match(cid):
            seen.add(cid)
        try:
            added = datetime.date.fromisoformat(str(v.get("dateAdded", "")))
        except ValueError:
            continue
        dated += 1
        if not since <= added <= until:
            continue
        cve = _clean(v.get("cveID", "")).strip()
        valid = bool(KEV_CVE_RE.match(cve))
        ransom = " (랜섬웨어 악용 확인)" if v.get("knownRansomwareCampaignUse") == "Known" else ""
        title = (f"{_clean(v.get('vendorProject', ''))} {_clean(v.get('product', ''))}: "
                 f"{_clean(v.get('vulnerabilityName', ''))}")
        entries.append({
            "cve": cve if valid else "",
            "title": f"[KEV] {title.strip()}{ransom}",
            "link": f"https://nvd.nist.gov/vuln/detail/{cve}" if valid else "",
            "pubDate": added.isoformat(),
            "description": f"{cve if valid else ''} 조치 기한 {_clean(v.get('dueDate', ''))}",
        })
    # 배열은 있는데 날짜를 하나도 못 읽으면 형식이 바뀐 것이다. 14일 안에 추가분이 없는
    # 것과 구분이 안 되므로 조용히 0건으로 넘기지 않는다(codex 검토 12-23).
    # cveID 를 전부 못 읽는 경우는 scan 의 "entry_id 추출 전건 실패"가 잡는다.
    if not dated:
        raise ValueError("KEV 항목에서 dateAdded 를 하나도 읽지 못했다 (형식 변경?)")
    if catalog is not None:
        catalog.update(seen)
    return entries


def _clean(value) -> str:
    """JSON 문자열을 SQLite 에 넣을 수 있는 UTF-8 로. 짝 없는 서로게이트(\\ud800 등)는
    json 파싱은 통과하지만 INSERT 에서 UnicodeEncodeError 가 난다."""
    return str(value or "").encode("utf-8", "replace").decode("utf-8")


def extract_cves(entry: dict) -> str:
    found = CVE_RE.findall(entry["title"] + " " + entry["description"])
    return ",".join(sorted({c.upper() for c in found}))


# ---------------------------------------------------------------- DB

def get_conn(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    # timeout=30: cron 중복 기동 시 'database is locked' 크래시 대신 대기.
    conn = sqlite3.connect(db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")  # 동시 read/write 내성
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS advisories (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        source      TEXT NOT NULL,
        entry_id    TEXT NOT NULL,
        title       TEXT NOT NULL,
        url         TEXT NOT NULL,
        published   TEXT,
        cves        TEXT,
        detected_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        notified    INTEGER NOT NULL DEFAULT 0,
        UNIQUE(source, entry_id)
    );
    CREATE TABLE IF NOT EXISTS scan_log (
        id      INTEGER PRIMARY KEY AUTOINCREMENT,
        ran_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        source  TEXT NOT NULL,
        fetched INTEGER,
        new     INTEGER,
        skipped INTEGER DEFAULT 0,
        error   TEXT
    );
    -- 마지막으로 받은 KEV 목록 전체의 CVE. 다른 소스 권고문에 "실제 악용 확인"을 표시한다.
    -- KEV 를 못 받은 회차에는 지난 목록을 그대로 쓴다.
    CREATE TABLE IF NOT EXISTS kev_catalog (
        cve TEXT PRIMARY KEY
    );
    -- 상태를 잃었을 때 이슈 표식에서 되찾은 ID. 그 회차에 실패한 소스가 다음 회차에
    -- 돌아와도 대조할 수 있게 남겨 둔다.
    CREATE TABLE IF NOT EXISTS recovered_ids (
        source   TEXT NOT NULL,
        entry_id TEXT NOT NULL,
        PRIMARY KEY (source, entry_id)
    );
    """)
    # 기존 DB 마이그레이션: scan_log.skipped 컬럼 없으면 추가
    cols = {r[1] for r in conn.execute("PRAGMA table_info(scan_log)")}
    if "skipped" not in cols:
        conn.execute("ALTER TABLE scan_log ADD COLUMN skipped INTEGER DEFAULT 0")
    return conn


# ---------------------------------------------------------------- 스캔

def scan(conn: sqlite3.Connection):
    """모든 소스를 fetch해서 (신규 권고문 행 목록, 오류 메시지 목록)을 반환한다.

    오류 목록이 비어있지 않으면 호출부가 nonzero exit로 모니터링에 알린다.
    entry_id 추출이 전건 실패(링크 포맷 변경 등)하면 조용히 넘기지 않고 오류로 기록."""
    new_ids: list[int] = []
    errors: list[str] = []
    catalog: set[str] = set()
    for key, src in SOURCES.items():
        fetched = new = skipped = 0
        error = None
        try:
            raw = fetch(src["rss"])
            if raw is None:
                error = "404 (피드 위치 변경?)"
            else:
                parse = src.get("parse")
                entries = parse(raw, catalog) if parse else parse_rss(raw)
                for entry in entries:
                    entry_id = src["entry_id"](entry)
                    if not entry_id:
                        skipped += 1  # 고유 ID 추출 실패 — 조용히 버리지 않고 집계
                        continue
                    fetched += 1
                    try:
                        cur = conn.execute(
                            "INSERT INTO advisories (source, entry_id, title, url, published, cves)"
                            " VALUES (?,?,?,?,?,?)",
                            (key, entry_id, entry["title"], entry["link"],
                             entry["pubDate"], extract_cves(entry)))
                        new_ids.append(cur.lastrowid)
                        new += 1
                    except sqlite3.IntegrityError:
                        pass  # 이미 본 항목
                    except (sqlite3.Error, UnicodeError) as e:
                        # 항목 하나 때문에 그 소스의 나머지 항목까지 이번 회차에서 빠지지 않게
                        fetched -= 1
                        skipped += 1
                        print(f"[warn] {key}: 항목 적재 실패, 건너뜀 ({type(e).__name__})")
                # 항목은 있는데 하나도 ID를 못 뽑았으면 = 추출 로직 붕괴 (무증상 실명 방지)
                if entries and fetched == 0:
                    error = f"entry_id 추출 전건 실패 — {len(entries)}건 전부 스킵 (링크 포맷 변경?)"
        except Exception as e:  # 소스 하나가 죽어도 나머지는 계속
            error = str(e)
        if error:
            errors.append(f"{key}: {error}")
        conn.execute(
            "INSERT INTO scan_log (source, fetched, new, skipped, error) VALUES (?,?,?,?,?)",
            (key, fetched, new, skipped, error))
        status = f"error={error}" if error else "ok"
        print(f"[scan] {key}: fetched={fetched} new={new} skipped={skipped} {status}")
    if catalog:
        _replace_kev_catalog(conn, catalog)
    conn.commit()
    if not new_ids:
        return [], errors
    marks = ",".join("?" * len(new_ids))
    rows = conn.execute(
        f"SELECT * FROM advisories WHERE id IN ({marks}) ORDER BY source, id", new_ids).fetchall()
    return rows, errors


# KEV 목록은 거의 늘기만 한다. 새로 받은 목록이 지난 목록의 이 비율보다 작으면 잘린 응답으로 보고 바꾸지 않는다.
KEV_SHRINK_RATIO = 0.9


def _replace_kev_catalog(conn: sqlite3.Connection, catalog: set[str]) -> None:
    """받은 회차에만 통째로 바꾼다. 실패한 회차에 지우면 표시가 사라진다."""
    old = conn.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0]
    if len(catalog) < old * KEV_SHRINK_RATIO:
        print(f"[warn] KEV 목록이 {old}건에서 {len(catalog)}건으로 줄었다. 지난 목록을 유지한다.")
        return
    conn.execute("DELETE FROM kev_catalog")
    conn.executemany("INSERT OR IGNORE INTO kev_catalog (cve) VALUES (?)",
                     [(c,) for c in sorted(catalog)])


def mark_notified(conn: sqlite3.Connection, rows: list[sqlite3.Row]) -> None:
    conn.executemany("UPDATE advisories SET notified=1 WHERE id=?", [(r["id"],) for r in rows])
    conn.commit()


# 한 번에 알릴 최대 건수. 오래 끊겼다 복구될 때 수백 건짜리 메일 한 통이 되는 것을 막는다.
# 초과분은 notified=0으로 남아 다음 회차에 이어서 나간다.
MAX_PENDING = 200


def pending(conn: sqlite3.Connection, limit: int = MAX_PENDING) -> list[sqlite3.Row]:
    """아직 알리지 못한 권고문. 이번 회차 신규 + 지난 회차에 못 보낸 것.

    이번 실행에서 INSERT된 행만 보내면, 발송이 실패한 회차의 권고문이 영구히 사라진다.
    다음 회차에는 UNIQUE 충돌로 더 이상 '신규'가 아니라서 조회 대상에서 빠지기 때문이다.
    실측(2026-09-17): 메일 Secrets 미설정 상태로 10일 돌면서 18건이 이 경로로 유실됐다.
    DB에 notified=0으로 남아 있었지만 그 값을 읽는 코드가 없었다.

    발송 성공으로 mark_notified 하기 전까지 notified=0으로 남는 것, 그 자체가 큐다.
    별도 큐 테이블을 두지 않는 이유는 두 곳이 어긋날 여지를 만들지 않기 위해서다.
    """
    return conn.execute(
        "SELECT * FROM advisories WHERE notified=0 ORDER BY source, id LIMIT ?",
        (limit,)).fetchall()


def pending_count(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM advisories WHERE notified=0").fetchone()[0]


def save_recovered(conn: sqlite3.Connection, keys: set[tuple[str, str]]) -> None:
    conn.executemany("INSERT OR IGNORE INTO recovered_ids (source, entry_id) VALUES (?,?)",
                     sorted(keys))
    conn.commit()


def mark_recovered(conn: sqlite3.Connection) -> int:
    """recovered_ids 에 있는 미발송 행을 이미 알린 것으로 표시한다. 바뀐 행 수를 돌려준다.

    매 회차 부른다. 상태를 잃은 회차에 한 소스가 실패했다가 다음 회차에 돌아와도
    그 소스의 지난 권고문이 다시 나가지 않게 하기 위해서다(codex 검토 12-23)."""
    cur = conn.execute(
        "UPDATE advisories SET notified=1 WHERE notified=0 AND EXISTS ("
        " SELECT 1 FROM recovered_ids r"
        " WHERE r.source = advisories.source AND r.entry_id = advisories.entry_id)")
    conn.commit()
    return cur.rowcount


# ---------------------------------------------------------------- 표시

KEYWORDS_ENV = "ADVISORY_KEYWORDS"
KEYWORD_MAX = 50       # 키워드 하나의 최대 길이
KEYWORDS_MAX = 50      # 키워드 최대 개수
TAG_KEV = "KEV 등재"


def load_keywords(raw: str | None = None) -> list[str]:
    """ADVISORY_KEYWORDS (쉼표 구분) → 관심 키워드 목록. 길이와 개수에 상한을 둔다."""
    raw = os.environ.get(KEYWORDS_ENV, "") if raw is None else raw
    out: list[str] = []
    for k in _LOG_CTRL_RE.sub(" ", raw).split(","):
        k = k.strip()
        if k and len(k) <= KEYWORD_MAX and k.lower() not in (x.lower() for x in out):
            out.append(k)
        if len(out) >= KEYWORDS_MAX:
            break
    return out


def annotate(conn: sqlite3.Connection, rows, keywords: list[str] | None = None) -> list[dict]:
    """알림에 쓸 행을 dict 로 바꾸고 tags 를 붙인다.

    - KEV 등재: KISA, Fortinet 권고문의 CVE 중 하나라도 KEV 목록에 있으면
    - 관심: 키워드가 제목이나 CVE 에 들어 있으면(대소문자 무시)
    알림에서 빼지 않고 표시만 한다. 거르다 놓치는 것보다 표시하고 다 보내는 쪽을 택한다."""
    kev = {r[0] for r in conn.execute("SELECT cve FROM kev_catalog")}
    keywords = load_keywords() if keywords is None else keywords
    out = []
    for r in rows:
        d = dict(r)
        tags = []
        cves = set(filter(None, (d.get("cves") or "").split(",")))
        if d.get("source") != "KEV" and cves & kev:
            tags.append(TAG_KEV)
        hay = f"{d.get('title') or ''} {d.get('cves') or ''}".lower()
        hits = [k for k in keywords if k.lower() in hay]
        if hits:
            tags.append("관심: " + ", ".join(hits[:3]))
        d["tags"] = tags
        out.append(d)
    return out


# ---------------------------------------------------------------- CLI

_LOG_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _one_line(s) -> str:
    """피드 값을 로그 한 줄로. 줄바꿈이 남으면 다음 줄의 `::error::` 같은 문자열이
    GitHub Actions 워크플로 명령으로 해석돼 공개 실행 화면에 가짜 주석이 생긴다."""
    return _LOG_CTRL_RE.sub(" ", str(s or ""))


def print_rows(rows) -> None:
    for r in rows:
        cve = f" [{_one_line(r['cves'])}]" if r["cves"] else ""
        tags = r["tags"] if isinstance(r, dict) and r.get("tags") else []
        mark = "".join(f"[{_one_line(t)}] " for t in tags)
        print(f"  - ({_one_line(r['source'])}) {mark}{_one_line(r['title'])}{cve}")
        print(f"    {_one_line(r['url'])}")


def write_step_summary(rows, head: str) -> None:
    """GitHub Actions 실행 화면(Job Summary)에 표를 남긴다. Actions 밖에서는 아무것도 안 한다.

    전달 채널이 아니다. 어느 채널도 안 켜져 있을 때 무엇이 쌓였는지 사람이 보는 자리다."""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    from notify_github import TABLE_HEAD, render_rows
    lines = [f"### {head.removeprefix('[done] ')}", "", *TABLE_HEAD, *render_rows(rows), ""]
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except OSError as e:
        print(f"[warn] Job Summary 쓰기 실패: {e}")


def _recover_from_issues(conn: sqlite3.Connection) -> None:
    """상태를 잃었을 때(빈 DB) 이미 이슈로 올린 권고문의 ID 를 되찾아 recovered_ids 에 둔다.

    DB 는 Actions 캐시에만 있어서 캐시가 지워지면 같은 권고문이 또 나간다. 이슈 본문에
    남긴 표식(notify_github.LEDGER_PREFIX)이 캐시 밖의 기록 역할을 한다. 읽지 못하면
    지금까지처럼 전부 알린다. 중복은 되돌릴 수 있지만 누락은 되돌릴 수 없다.

    --no-mail 이어도 읽는다. 표시만 바로잡을 뿐 보내지 않고, 여기서 건너뛰면 다음 회차는
    DB 가 비어 있지 않아 대조할 기회가 없다."""
    from notify_github import recover_ledger
    keys = recover_ledger()
    if keys is None:
        print("[warn] 이슈 기록을 읽지 못했다 (채널 꺼짐 또는 오류). 수집분을 그대로 알린다.")
        return
    save_recovered(conn, keys)
    print(f"[recover] 이슈 기록에서 {len(keys)}건을 되찾았다.")


# 종료 코드 (모니터링/스케줄러가 $? 로 이상 감지)
EXIT_OK = 0
EXIT_SOURCE_ERROR = 3   # 소스 fetch/파싱/추출 오류 (일부 성공했을 수 있음)
EXIT_MAIL_FAILED = 4    # 켜진 알림 채널 중 하나라도 실패(설정됐는데 안 감)
EXIT_MAIL_UNCONFIGURED = 5  # 보낼 것이 있는데 켜진 채널이 없음 (--require-notify 일 때만)


def main() -> int:
    ap = argparse.ArgumentParser(description="KISA, Fortinet PSIRT, CISA KEV 보안 권고문 수집기")
    ap.add_argument("--no-mail", action="store_true", help="알림 생략 (수집만)")
    ap.add_argument("--require-notify", "--require-mail", dest="require_notify",
                    action="store_true",
                    help="켜진 알림 채널(메일, GitHub 이슈)이 하나도 없으면 오류. "
                         "무인 실행(CI, cron)에서 켠다. --require-mail 은 옛 이름")
    ap.add_argument("--list", type=int, metavar="N", help="최근 N건 조회 후 종료")
    ap.add_argument("--pending", action="store_true", help="미발송 권고문 조회 후 종료")
    ap.add_argument("--seed", action="store_true",
                    help="DB가 비었을 때 알림 없이 적재만. 진짜 첫 실행에만 쓴다")
    args = ap.parse_args()

    conn = get_conn()
    try:
        if args.list is not None:  # --list 0 도 "0건 조회"로 처리 (스캔 실행 방지)
            rows = conn.execute(
                "SELECT * FROM advisories ORDER BY id DESC LIMIT ?", (args.list,)).fetchall()
            print(f"=== 최근 수집 {len(rows)}건 ===")
            print_rows(rows)
            return EXIT_OK

        if args.pending:
            rows = pending(conn)
            total = pending_count(conn)
            print(f"=== 미발송 {total}건 (표시 {len(rows)}건) ===")
            print_rows(rows)
            return EXIT_OK

        empty = conn.execute("SELECT COUNT(*) FROM advisories").fetchone()[0] == 0
        new_rows, errors = scan(conn)
        exit_code = EXIT_SOURCE_ERROR if errors else EXIT_OK
        if errors:
            print(f"[warn] 소스 오류 {len(errors)}건: " + " / ".join(errors))

        # 🛑 "DB가 비었다"를 "첫 실행이다"로 읽으면 안 된다. 상태를 잃은 것도
        #    비어 보인다. 그래서 seed 는 --seed 를 줄 때만 한다.
        #
        #    2026-11-10 실측. GitHub Actions 캐시는 일정 기간 쓰이지 않으면
        #    지워진다. 예약이 10-20 에 멈춘 뒤 캐시가 사라졌고, 되살린 첫 실행이
        #    "Cache not found for input keys: advisory-db-" 로 빈 DB를 받았다.
        #    그때 이 분기가 seed 로 들어가 권고문 60건을 "이미 알림"으로 찍었다.
        #    21일분 권고문이 메일 한 통 없이 사라졌다. 예약이 멈춘 것은 눈에
        #    보였지만, 되살아난 실행이 조용히 삼킨 것은 안 보였다.
        #
        #    알림 폭탄은 이제 MAX_PENDING 이 막는다. seed 가 그 일을 겸할 이유가
        #    없어졌고, 겸하는 동안 유실 경로가 돼 있었다.
        if empty and args.seed:
            mark_notified(conn, new_rows)
            print(f"[done] seed 완료 - {len(new_rows)}건 적재 (요청대로 알림 생략)")
            return exit_code
        if args.seed:
            print("[warn] --seed 는 DB가 비어 있을 때만 쓴다. 이번에는 일반 실행으로 처리한다.")
        if empty:
            print(f"[warn] DB가 비어 있었다. 수집한 {len(new_rows)}건을 미발송으로 두고 이슈 기록과 대조한다.")
            print("[warn] 진짜 첫 실행이면 --seed 로 다시 돌려 알림 없이 적재한다.")
            _recover_from_issues(conn)
        if mark_recovered(conn):
            sent = {r["id"] for r in conn.execute("SELECT id FROM advisories WHERE notified=1")}
            new_rows = [r for r in new_rows if r["id"] not in sent]

        rows = annotate(conn, pending(conn))
        total_pending = pending_count(conn)
        if not rows:
            print("[done] 신규 권고문 없음")
            return exit_code

        backlog = max(0, total_pending - len(new_rows))
        head = f"[done] 발송 대상 {len(rows)}건 (이번 신규 {len(new_rows)}, 이월 {backlog})"
        if total_pending > len(rows):
            head += f", {total_pending - len(rows)}건은 다음 회차로"
        print(head + ":")
        print_rows(rows)
        write_step_summary(rows, head)

        if args.no_mail:
            return exit_code

        # 지연 import
        from notify import mail_status, send_new_advisories
        from notify_github import issue_status, send_issue

        # 채널마다 None(꺼짐), True(성공), False(켜졌는데 실패).
        # 이슈가 여러 개로 나뉘면 올라간 묶음마다 바로 큐에서 뺀다. 뒤 묶음이 실패해도
        # 앞 묶음이 다음 회차에 다시 올라가 중복 게시되지 않게.
        results = {"mail": send_new_advisories(rows),
                   "issue": send_issue(rows, on_delivered=lambda part: mark_notified(conn, part))}
        print(f"[notify] mail={results['mail']} ({mail_status()}), "
              f"issue={results['issue']} ({issue_status()})")

        # 한 채널이라도 받았으면 큐에서 뺀다. 다른 채널의 실패는 종료 코드로 드러낸다.
        # 다 실패했으면 큐에 남아 다음 회차에 다시 나간다.
        if any(v is True for v in results.values()):
            mark_notified(conn, rows)
            print(f"[notify] {len(rows)}건 전달 완료")
        else:
            print(f"[notify] {len(rows)}건은 미발송으로 남는다. 다음 회차에 다시 나간다")

        if any(v is False for v in results.values()):
            failed = [k for k, v in results.items() if v is False]
            print(f"[notify] 실패한 채널: {', '.join(failed)}")
            if exit_code == EXIT_OK:
                exit_code = EXIT_MAIL_FAILED
        elif all(v is None for v in results.values()):
            # 콘솔 대체는 사람이 보고 있는 터미널에서만 대체다. 무인 실행에서 콘솔은
            # 버리는 곳이라, 여기를 성공으로 처리하면 매일 초록불을 켜면서 권고문을 흘린다.
            if args.require_notify:
                print(f"[notify] --require-notify: 보낼 것이 {len(rows)}건인데 켜진 채널이 없다")
                if exit_code == EXIT_OK:
                    exit_code = EXIT_MAIL_UNCONFIGURED
            else:
                print("[notify] 켜진 채널 없음. 콘솔 출력으로 대체 (위 목록)")
        return exit_code
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # Windows cp949 콘솔 대비
    except Exception:
        pass
    sys.exit(main())
