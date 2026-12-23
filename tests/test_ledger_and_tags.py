"""캐시 밖 기록(이슈 표식), KEV 등재 표시, 관심 키워드, 빈 피드 오류, 메일 입력 방어.

표준 라이브러리만 쓴다. 네트워크는 쓰지 않는다.
    python -m unittest discover -s tests -v
"""
import contextlib
import datetime
import io
import json
import os
import smtplib
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import notify  # noqa: E402
import notify_github as gh  # noqa: E402
import watcher  # noqa: E402

TODAY = datetime.date(2026, 12, 8)
RSS_EMPTY = b'<?xml version="1.0"?><rss><channel><title>x</title></channel></rss>'


def kev(*vulns):
    return json.dumps({"vulnerabilities": list(vulns)}).encode("utf-8")


def kev_item(cve="CVE-2026-0001", added="2026-12-07"):
    return {"cveID": cve, "vendorProject": "V", "product": "P",
            "vulnerabilityName": "N", "dateAdded": added, "dueDate": "2026-12-28"}


def row(**kw):
    base = {"id": 1, "source": "KISA", "entry_id": "71234", "title": "t",
            "url": "https://example.com/a", "cves": "", "published": "2026-12-08"}
    base.update(kw)
    return base


def quiet():
    return contextlib.redirect_stdout(io.StringIO())


class EmptyFeedTest(unittest.TestCase):

    def test_항목이_0건인_RSS_는_오류(self):
        with self.assertRaises(ValueError):
            watcher.parse_rss(RSS_EMPTY)

    def test_scan_은_빈_피드를_소스_오류로_센다(self):
        only = {"KISA": watcher.SOURCES["KISA"]}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(watcher, "SOURCES", only), \
                mock.patch.object(watcher, "fetch", return_value=RSS_EMPTY), quiet():
            conn = watcher.get_conn(Path(d) / "t.db")
            rows, errors = watcher.scan(conn)
            log = conn.execute("SELECT error FROM scan_log").fetchone()[0]
            conn.close()
        self.assertEqual(rows, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("0건", log)

    def test_KEV_14일_안에_추가분이_없으면_오류가_아니다(self):
        out = watcher.parse_kev(kev(kev_item(added="2020-01-01")), today=TODAY)
        self.assertEqual(out, [])


class KevCatalogTest(unittest.TestCase):

    def test_기간과_상관없이_전체_CVE_를_모은다(self):
        cat = set()
        watcher.parse_kev(kev(kev_item("CVE-2021-0001", "2021-01-01"), kev_item("CVE-2026-0001"),
                              kev_item("bad/../id")), today=TODAY, catalog=cat)
        self.assertEqual(cat, {"CVE-2021-0001", "CVE-2026-0001"})

    def test_구조가_틀리면_목록을_채우지_않는다(self):
        cat = set()
        with self.assertRaises(ValueError):
            watcher.parse_kev(b'{"x": 1}', today=TODAY, catalog=cat)
        self.assertEqual(cat, set())

    def test_목록이_크게_줄면_잘린_응답으로_보고_유지한다(self):
        with tempfile.TemporaryDirectory() as d, quiet() as out:
            conn = watcher.get_conn(Path(d) / "t.db")
            full = {f"CVE-2020-{i:04d}" for i in range(1000, 1100)}
            watcher._replace_kev_catalog(conn, full)
            watcher._replace_kev_catalog(conn, {"CVE-2020-1000"})
            kept = conn.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0]
            watcher._replace_kev_catalog(conn, full | {"CVE-2026-0001"})
            grown = conn.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0]
            conn.close()
        self.assertEqual((kept, grown), (100, 101))
        self.assertIn("지난 목록을 유지", out.getvalue())

    def test_scan_이_목록을_저장하고_실패한_회차에는_지우지_않는다(self):
        only = {"KEV": watcher.SOURCES["KEV"]}
        payload = kev(kev_item("CVE-2021-0001", "2021-01-01"))
        with tempfile.TemporaryDirectory() as d, mock.patch.object(watcher, "SOURCES", only), quiet():
            conn = watcher.get_conn(Path(d) / "t.db")
            with mock.patch.object(watcher, "fetch", return_value=payload):
                watcher.scan(conn)
            with mock.patch.object(watcher, "fetch", side_effect=OSError("down")):
                _, errors = watcher.scan(conn)
            cves = [r[0] for r in conn.execute("SELECT cve FROM kev_catalog")]
            conn.close()
        self.assertEqual(len(errors), 1)
        self.assertEqual(cves, ["CVE-2021-0001"])


class CveExtractTest(unittest.TestCase):

    def test_긴_번호를_잘라_읽지_않고_소문자도_읽는다(self):
        e = {"title": "CVE-2026-12345678 and cve-2026-1234, cve-2026-5555abc",
             "description": "xCVE-2026-9999 CVE-2026-7777와"}
        self.assertEqual(watcher.extract_cves(e), "CVE-2026-1234,CVE-2026-7777")


class AnnotateTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = watcher.get_conn(Path(self.tmp.name) / "t.db")
        self.conn.execute("INSERT INTO kev_catalog (cve) VALUES ('CVE-2026-0001')")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_다른_소스의_CVE_가_KEV_에_있으면_표시(self):
        out = watcher.annotate(self.conn, [row(cves="CVE-2025-9,CVE-2026-0001")], keywords=[])
        self.assertEqual(out[0]["tags"], [watcher.TAG_KEV])

    def test_KEV_자신에는_KEV_표시를_붙이지_않는다(self):
        out = watcher.annotate(self.conn, [row(source="KEV", cves="CVE-2026-0001")], keywords=[])
        self.assertEqual(out[0]["tags"], [])

    def test_관심_키워드는_대소문자를_가리지_않는다(self):
        out = watcher.annotate(self.conn, [row(title="FortiOS SSL-VPN heap overflow")],
                               keywords=["fortios", "Apache"])
        self.assertEqual(out[0]["tags"], ["관심: fortios"])

    def test_키워드는_환경_변수에서_읽고_상한을_둔다(self):
        raw = "FortiOS, fortios,," + "x" * (watcher.KEYWORD_MAX + 1) + ",a\nb"
        self.assertEqual(watcher.load_keywords(raw), ["FortiOS", "a b"])
        many = ",".join(f"k{i}" for i in range(watcher.KEYWORDS_MAX + 10))
        self.assertEqual(len(watcher.load_keywords(many)), watcher.KEYWORDS_MAX)
        with mock.patch.dict(os.environ, {watcher.KEYWORDS_ENV: "Ivanti"}):
            self.assertEqual(watcher.load_keywords(), ["Ivanti"])

    def test_표시는_이슈_표와_제목에_나온다(self):
        r = row(tags=[watcher.TAG_KEV, "관심: [x](javascript:1)"])
        line = gh.render_rows([r])[0]
        self.assertIn("**KEV 등재**", line)
        self.assertNotIn("[x](", line)
        self.assertEqual(gh._tag_summary([r, row(tags=[])]), " (KEV 등재 1건, 관심 1건)")
        self.assertEqual(gh._tag_summary([row()]), "")


class LedgerTest(unittest.TestCase):

    def test_토큰은_주석을_닫을_수_있는_값을_거절(self):
        self.assertEqual(gh.ledger_token(row(source="FORTINET", entry_id="FG-IR-26-001")),
                         "FORTINET/FG-IR-26-001")
        for bad in ("a--b", "x-->", "a b", "a>b", "-a", "", "가", "123\n"):
            self.assertIsNone(gh.ledger_token(row(entry_id=bad)), bad)
        self.assertIsNone(gh.ledger_token({"source": "KISA"}))

    def test_본문에_기록이_남고_다시_읽힌다(self):
        rows = [row(entry_id="1"), row(source="KEV", entry_id="CVE-2026-0001"),
                row(entry_id="bad--id")]
        (body, part), = gh.build_chunks(rows)
        self.assertEqual(len(part), 3)
        self.assertTrue(body.endswith("<!-- advisory-watcher:ids KISA/1 KEV/CVE-2026-0001 -->"))
        self.assertEqual(gh.parse_ledger(body), {("KISA", "1"), ("KEV", "CVE-2026-0001")})

    def test_기록을_넣어도_본문_상한을_넘지_않는다(self):
        rows = [row(id=i, entry_id=str(10 ** 6 + i), title="가" * 190) for i in range(800)]
        chunks = gh.build_chunks(rows)
        self.assertGreater(len(chunks), 1)
        self.assertTrue(all(len(b) <= gh.BODY_LIMIT for b, _ in chunks))
        got = set().union(*(gh.parse_ledger(b) for b, _ in chunks))
        self.assertEqual(len(got), 800)

    def test_형식이_틀린_기록은_버린다(self):
        body = "<!-- advisory-watcher:ids KISA/1 kisa/2 KISA/a--b -->"
        self.assertEqual(gh.parse_ledger(body), {("KISA", "1")})
        self.assertEqual(gh.parse_ledger(None), set())


class RecoverLedgerTest(unittest.TestCase):

    ENV = {"ADVISORY_ISSUE_REPO": "owner/repo", "GITHUB_TOKEN": "tkn-secret"}

    def issue(self, ids, login="github-actions[bot]", **extra):
        it = {"user": {"login": login}, "body": "| t |\n\n<!-- advisory-watcher:ids "
              + " ".join(ids) + " -->"}
        it.update(extra)
        return it

    def run_recover(self, pages, env=None):
        calls = []

        def fake(url, token):
            calls.append(url)
            res = pages[len(calls) - 1]
            if isinstance(res, Exception):
                raise res
            return res
        with mock.patch.dict(os.environ, env if env is not None else self.ENV, clear=True), \
                mock.patch.object(gh, "_get_json", side_effect=fake), quiet() as out:
            got = gh.recover_ledger(now=datetime.datetime(2026, 12, 23, tzinfo=datetime.timezone.utc))
        return got, calls, out.getvalue()

    def test_정해진_작성자의_이슈만_믿는다(self):
        got, calls, _ = self.run_recover([[
            self.issue(["KISA/1"]),
            self.issue(["KEV/CVE-2026-0001"], login="someone"),
            self.issue(["KISA/2"], pull_request={}),
            "junk",
        ]])
        self.assertEqual(got, {("KISA", "1")})
        self.assertEqual(len(calls), 1)
        self.assertIn("state=all", calls[0])
        self.assertIn("creator=github-actions%5Bbot%5D", calls[0])
        self.assertIn("since=2026-08-25", calls[0])

    def test_작성자를_바꿀_수_있다(self):
        env = dict(self.ENV, ADVISORY_ISSUE_AUTHOR="me")
        got, _, _ = self.run_recover([[self.issue(["KISA/1"], login="me")]], env=env)
        self.assertEqual(got, {("KISA", "1")})

    def test_100건이면_다음_쪽을_읽는다(self):
        first = [self.issue([f"KISA/{i}"]) for i in range(100)]
        got, calls, _ = self.run_recover([first, [self.issue(["KISA/x"])]])
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(got), 101)

    def test_채널이_꺼져_있으면_None(self):
        got, calls, _ = self.run_recover([], env={})
        self.assertIsNone(got)
        self.assertEqual(calls, [])

    def test_읽기에_실패하면_None_이고_토큰을_찍지_않는다(self):
        err = urllib.error.HTTPError("https://api.github.com", 403, "tkn-secret", {}, None)
        got, _, out = self.run_recover([err])
        self.assertIsNone(got)
        self.assertIn("403", out)
        self.assertNotIn("tkn-secret", out)

    def test_배열이_아닌_응답은_실패(self):
        got, _, _ = self.run_recover([{"message": "x"}])
        self.assertIsNone(got)


class MainRecoveryTest(unittest.TestCase):
    """빈 DB(캐시 삭제)에서 이미 이슈로 올린 권고문은 다시 알리지 않는다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "t.db"
        self._argv = sys.argv

        self.feed = [("KISA", "1"), ("KISA", "2")]

        def fake_scan(conn):
            ids = []
            for src, eid in self.feed:
                cur = conn.execute(
                    "INSERT OR IGNORE INTO advisories (source, entry_id, title, url) VALUES (?,?,?,?)",
                    (src, eid, f"t{eid}", f"https://example.com/{eid}"))
                if cur.rowcount:
                    ids.append(cur.lastrowid)
            conn.commit()
            marks = ",".join("?" * len(ids)) or "NULL"
            return conn.execute(f"SELECT * FROM advisories WHERE id IN ({marks})", ids).fetchall(), []
        real_get_conn = watcher.get_conn
        self.patches = [
            mock.patch.object(watcher, "scan", fake_scan),
            mock.patch.object(watcher, "get_conn", lambda *a, **k: real_get_conn(self.db)),
            mock.patch.object(notify, "send_new_advisories", return_value=None),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        sys.argv = self._argv
        self.tmp.cleanup()

    def _run(self, recovered):
        sent = []

        def fake_issue(rows, on_delivered=None):
            sent.extend(r["entry_id"] for r in rows)
            if on_delivered:
                on_delivered(rows)
            return True
        sys.argv = ["watcher.py", "--require-notify"]
        with mock.patch.object(gh, "recover_ledger", return_value=recovered), \
                mock.patch.object(gh, "send_issue", side_effect=fake_issue), \
                mock.patch.dict(os.environ, {}, clear=False), quiet() as out:
            os.environ.pop("GITHUB_STEP_SUMMARY", None)
            code = watcher.main()
        return code, sent, out.getvalue()

    def _pending(self):
        conn = watcher.get_conn(self.db)
        try:
            return watcher.pending_count(conn)
        finally:
            conn.close()

    def test_이슈_기록에_있는_건은_빼고_보낸다(self):
        code, sent, out = self._run({("KISA", "1"), ("FORTINET", "FG-IR-26-001")})
        self.assertEqual(code, watcher.EXIT_OK)
        self.assertEqual(sent, ["2"])
        self.assertIn("이월 0", out)
        self.assertEqual(self._pending(), 0)

    def test_그_회차에_실패한_소스가_돌아와도_다시_보내지_않는다(self):
        # 1회차: KISA 만 받았다. 2회차: Fortinet 이 돌아왔다. DB 는 이미 비어 있지 않다
        self._run({("FORTINET", "FG-IR-26-001")})
        self.feed = [("KISA", "1"), ("KISA", "2"), ("FORTINET", "FG-IR-26-001"),
                     ("FORTINET", "FG-IR-26-002")]
        code, sent, _ = self._run(None)
        self.assertEqual(code, watcher.EXIT_OK)
        self.assertEqual(sent, ["FG-IR-26-002"])

    def test_기록을_못_읽으면_전부_보낸다(self):
        code, sent, _ = self._run(None)
        self.assertEqual(code, watcher.EXIT_OK)
        self.assertEqual(sent, ["1", "2"])


class MailSafetyTest(unittest.TestCase):

    def test_javascript_링크는_메일에_걸지_않는다(self):
        msg = notify._build([row(url="javascript:alert(1)", title="x")], "a@example.com", "b@example.com")
        html_part = msg.get_body(("html",)).get_content()
        self.assertNotIn("href='javascript", html_part)
        self.assertNotIn("javascript:", msg.get_body(("plain",)).get_content())
        ok = notify._build([row()], "a@example.com", "b@example.com").get_body(("html",)).get_content()
        self.assertIn("href='https://example.com/a'", ok)

    def test_메일_제목에_표시_건수(self):
        msg = notify._build([row(tags=[watcher.TAG_KEV])], "a@example.com", "b@example.com")
        self.assertIn("KEV 등재 1건", msg["Subject"])

    def test_발송_실패_로그에_주소를_남기지_않는다(self):
        err = smtplib.SMTPRecipientsRefused({"victim@example.com": (550, b"no")})
        with mock.patch.object(notify, "_load_env",
                               return_value={"GMAIL_USER": "a@example.com", "GMAIL_APP_PASSWORD": "p"}), \
                mock.patch.object(smtplib, "SMTP", side_effect=err), quiet() as out:
            self.assertIs(notify.send_new_advisories([row()]), False)
        self.assertNotIn("victim", out.getvalue())
        self.assertIn("SMTPRecipientsRefused", out.getvalue())


if __name__ == "__main__":
    unittest.main()
