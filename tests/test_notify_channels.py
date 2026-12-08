"""알림 채널 테스트. GitHub 이슈 채널, 채널 조합에 따른 큐 처리와 종료 코드, 피드 입력 방어.

표준 라이브러리만 쓴다.
    python -m unittest discover -s tests -v
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import notify  # noqa: E402
import notify_github as gh  # noqa: E402
import watcher  # noqa: E402


def row(title="t", url="https://example.com/a", source="KISA", cves="", published="2026-12-08"):
    return {"title": title, "url": url, "source": source, "cves": cves, "published": published}


class MarkdownSafetyTest(unittest.TestCase):
    """RSS 제목과 링크는 바깥 값이다. 이슈 본문 마크다운을 깨거나 남을 호출하면 안 된다."""

    def test_파이프와_줄바꿈이_표를_깨지_않는다(self):
        line = gh.render_rows([row(title="a | b\n| c")])[0]
        self.assertEqual(line.count("\n"), 0)
        # 표 구분자 4칸 + 이스케이프된 파이프 2개
        self.assertEqual(line.count("\\|"), 2)

    def test_멘션이_알림을_보내지_않는다(self):
        line = gh.render_rows([row(title="ping @octocat")])[0]
        self.assertNotIn("@octocat", line)
        self.assertIn("@​octocat", line)

    def test_javascript_링크는_걸지_않는다(self):
        line = gh.render_rows([row(url="javascript:alert(1)")])[0]
        self.assertNotIn("javascript:", line)
        self.assertIn("링크 없음", line)

    def test_괄호가_든_링크가_마크다운_링크를_끊지_않는다(self):
        url = gh._safe_url("https://example.com/a)b (c)")
        self.assertNotIn(")", url)
        self.assertNotIn(" ", url)

    def test_링크_문법_문자를_제목에_넣어도_링크가_안_생긴다(self):
        line = gh.render_rows([row(title="[x](https://evil.example)")])[0]
        self.assertIn("\\[x\\]\\(", line)

    def test_제목_안의_URL_은_자동_링크가_되지_않는다(self):
        line = gh.render_rows([row(title="see https://evil.example and www.evil.example",
                                   url="javascript:x")])[0]
        self.assertNotIn("https://evil", line)
        self.assertNotIn("www.evil", line)

    def test_문자_참조로_호스트를_바꿀_수_없다(self):
        url = gh._safe_url("https://trusted.example&commat;other.example/?nttId=1")
        self.assertIn("\\&commat;", url)
        self.assertNotIn("(&", url)

    def test_사용자_정보가_든_링크는_걸지_않는다(self):
        self.assertIsNone(gh._safe_url("https://trusted.example@other.example/"))

    def test_정상_쿼리는_유지된다(self):
        self.assertEqual(gh._safe_url("https://www.boho.or.kr/a.do?bbsId=B1&nttId=2"),
                         "https://www.boho.or.kr/a.do?bbsId=B1\\&nttId=2")

    def test_긴_제목은_자른다(self):
        line = gh.render_rows([row(title="가" * 1000)])[0]
        self.assertLess(len(line), 600)


class BodySplitTest(unittest.TestCase):

    def test_상한을_넘으면_나누되_한_행도_버리지_않는다(self):
        rows = [row(title=f"권고문 {i} " + "x" * 190) for i in range(400)]
        bodies = gh.build_bodies(rows)
        self.assertGreater(len(bodies), 1)
        for b in bodies:
            self.assertLessEqual(len(b), gh.BODY_LIMIT)
        data_lines = sum(len(b.splitlines()) - len(gh.TABLE_HEAD) for b in bodies)
        self.assertEqual(data_lines, 400)


class _FakeRes:
    def __init__(self, payload):
        self.payload = payload

    def read(self, *a):
        return json.dumps(self.payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class IssueChannelTest(unittest.TestCase):

    def test_저장소를_명시하지_않으면_꺼져_있다(self):
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x"}, clear=True):
            self.assertIsNone(gh.send_issue([row()]))
            self.assertIn("ADVISORY_ISSUE_REPO", gh.issue_status())

    def test_저장소_형식이_틀리면_요청하지_않고_실패(self):
        env = {"GITHUB_TOKEN": "x", "ADVISORY_ISSUE_REPO": "a/b/../../orgs/x"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch("urllib.request.urlopen") as op, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIs(gh.send_issue([row()]), False)
            op.assert_not_called()

    def test_성공하면_True_와_요청_내용(self):
        env = {"GITHUB_TOKEN": "tok", "ADVISORY_ISSUE_REPO": "me/repo"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch("urllib.request.urlopen", return_value=_FakeRes({"number": 7})) as op, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIs(gh.send_issue([row()]), True)
        req = op.call_args[0][0]
        self.assertEqual(req.full_url, "https://api.github.com/repos/me/repo/issues")
        self.assertEqual(req.get_header("Authorization"), "Bearer tok")

    def test_HTTP_오류는_False_이고_토큰을_찍지_않는다(self):
        import urllib.error
        env = {"GITHUB_TOKEN": "secret-token", "ADVISORY_ISSUE_REPO": "me/repo"}
        # 응답 본문에 토큰이 들어 있어도 로그에 본문을 덤프하지 않아야 한다
        err = urllib.error.HTTPError("u", 403, "Forbidden", {},
                                     io.BytesIO(b'{"message":"bad secret-token"}'))
        buf = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch("urllib.request.urlopen", side_effect=err), \
                contextlib.redirect_stdout(buf):
            self.assertIs(gh.send_issue([row()]), False)
        self.assertIn("403", buf.getvalue())
        self.assertNotIn("secret-token", buf.getvalue())


class IssueChunkTest(unittest.TestCase):

    def _env(self):
        return mock.patch.dict(os.environ, {"GITHUB_TOKEN": "t", "ADVISORY_ISSUE_REPO": "me/r"},
                               clear=True)

    def test_뒤_묶음이_실패해도_앞_묶음은_전달로_알린다(self):
        import urllib.error
        rows = [row(title=f"권고문 {i} " + "x" * 190) for i in range(400)]
        n_chunks = len(gh.build_chunks(rows))
        self.assertGreater(n_chunks, 1)
        err = urllib.error.HTTPError("u", 502, "Bad", {}, io.BytesIO(b""))
        delivered = []
        with self._env(), \
                mock.patch("urllib.request.urlopen",
                           side_effect=[_FakeRes({"number": 1}), err]), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIs(gh.send_issue(rows, on_delivered=delivered.append), False)
        self.assertEqual(len(delivered), 1)
        self.assertEqual(delivered[0], gh.build_chunks(rows)[0][1])

    def test_이슈_번호가_없는_응답은_실패(self):
        with self._env(), \
                mock.patch("urllib.request.urlopen", return_value=_FakeRes({})), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIs(gh.send_issue([row()]), False)


class ChannelExitCodeTest(unittest.TestCase):
    """채널 조합별로 큐에서 빠지는지, 종료 코드가 무엇인지."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "t.db"
        self._argv = sys.argv
        self._scan = watcher.scan
        self._get_conn = watcher.get_conn
        watcher.get_conn = lambda *a, **k: self._get_conn(self.db)
        # 빈 DB 경고 분기를 피하려고 이미 알린 행 하나를 깔아 둔다
        conn = self._get_conn(self.db)
        conn.execute("INSERT INTO advisories (source, entry_id, title, url, notified)"
                     " VALUES ('KISA','old','o','https://example.com',1)")
        conn.commit()
        conn.close()

        def fake_scan(conn):
            cur = conn.execute("INSERT INTO advisories (source, entry_id, title, url)"
                               " VALUES ('KISA','n1','new','https://example.com/n1')")
            conn.commit()
            return [conn.execute("SELECT * FROM advisories WHERE id=?",
                                 (cur.lastrowid,)).fetchone()], []
        watcher.scan = fake_scan

    def tearDown(self):
        sys.argv = self._argv
        watcher.scan = self._scan
        watcher.get_conn = self._get_conn
        self.tmp.cleanup()

    def _run(self, mail, issue, *args):
        sys.argv = ["watcher.py", *args]
        with mock.patch.object(notify, "send_new_advisories", return_value=mail), \
                mock.patch.object(gh, "send_issue", return_value=issue), \
                mock.patch.dict(os.environ, {}, clear=False), \
                contextlib.redirect_stdout(io.StringIO()):
            os.environ.pop("GITHUB_STEP_SUMMARY", None)
            code = watcher.main()
        conn = self._get_conn(self.db)
        try:
            return code, watcher.pending_count(conn)
        finally:
            conn.close()

    def test_이슈만_켜져_있어도_전달되면_정상(self):
        self.assertEqual(self._run(None, True, "--require-notify"), (watcher.EXIT_OK, 0))

    def test_채널이_하나도_없으면_무인_실행은_5(self):
        self.assertEqual(self._run(None, None, "--require-notify"),
                         (watcher.EXIT_MAIL_UNCONFIGURED, 1))

    def test_옛_이름_require_mail_도_같다(self):
        self.assertEqual(self._run(None, None, "--require-mail"),
                         (watcher.EXIT_MAIL_UNCONFIGURED, 1))

    def test_손으로_돌리면_채널이_없어도_0(self):
        self.assertEqual(self._run(None, None), (watcher.EXIT_OK, 1))

    def test_한_채널이_실패하고_다른_채널이_받으면_큐에서_빠지고_4(self):
        self.assertEqual(self._run(False, True, "--require-notify"),
                         (watcher.EXIT_MAIL_FAILED, 0))

    def test_모두_실패하면_큐에_남고_4(self):
        self.assertEqual(self._run(False, False, "--require-notify"),
                         (watcher.EXIT_MAIL_FAILED, 1))


class FeedInputTest(unittest.TestCase):

    def test_엔티티_선언이_있는_피드는_거절(self):
        bomb = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><rss><channel></channel></rss>'
        with self.assertRaises(ValueError):
            watcher.parse_rss(bomb)

    def test_정상_피드는_통과(self):
        ok = b'<?xml version="1.0"?><rss><channel><item><title>x</title>' \
             b'<link>https://example.com/?nttId=1</link></item></channel></rss>'
        self.assertEqual(len(watcher.parse_rss(ok)), 1)

    def test_BOM_없는_UTF16_피드의_엔티티도_거절(self):
        bomb = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE r [<!ENTITY a "x">]>' \
               '<rss><channel><item><title>&a;</title></item></channel></rss>'
        with self.assertRaises(ValueError):
            watcher.parse_rss(bomb.encode("utf-16-le"))

    def test_CDATA_안의_DOCTYPE_문자열은_거절하지_않는다(self):
        ok = b'<?xml version="1.0"?><rss><channel><item><title>x</title>' \
             b'<description><![CDATA[<!DOCTYPE html> example]]></description>' \
             b'<link>https://example.com/?nttId=1</link></item></channel></rss>'
        self.assertEqual(len(watcher.parse_rss(ok)), 1)

    def test_너무_큰_응답은_끊는다(self):
        asked = []

        class Big(_FakeRes):
            def read(self, n=-1):
                asked.append(n)
                return b"x" * (n if n > 0 else 10)
        with mock.patch("urllib.request.urlopen", return_value=Big(None)):
            with self.assertRaises(ValueError):
                watcher.fetch("https://example.com/feed")
        # 상한 + 1 만 읽어야 한다. 전부 읽고 나서 거절하면 상한이 의미가 없다
        self.assertEqual(asked, [watcher.MAX_FEED_BYTES + 1])

    def test_로그에_찍는_제목에_줄바꿈이_남지_않는다(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            watcher.print_rows([row(title="a\n::error::fake")])
        self.assertFalse(any(l.startswith("::") for l in buf.getvalue().splitlines()))


if __name__ == "__main__":
    unittest.main()
