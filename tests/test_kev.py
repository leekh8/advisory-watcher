"""CISA KEV 소스 테스트. 응답 모양은 2026-12-08 공식 피드에서 받은 항목을 줄여 옮겼다.

    python -m unittest discover -s tests -v
"""
import datetime
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import watcher  # noqa: E402

TODAY = datetime.date(2026, 12, 8)


def kev(*items):
    return json.dumps({"title": "CISA Catalog of Known Exploited Vulnerabilities",
                       "catalogVersion": "2026.12.07", "count": len(items),
                       "vulnerabilities": list(items)}).encode("utf-8")


def item(cve="CVE-2026-12345", added="2026-12-07", ransom="Unknown"):
    return {"cveID": cve, "vendorProject": "Example", "product": "Gateway",
            "vulnerabilityName": "Example Gateway Command Injection", "dateAdded": added,
            "shortDescription": "x", "requiredAction": "Apply updates.",
            "dueDate": "2026-12-28", "knownRansomwareCampaignUse": ransom, "notes": ""}


class ParseKevTest(unittest.TestCase):

    def test_최근_추가분만_남긴다(self):
        out = watcher.parse_kev(kev(item(added="2026-12-07"), item(cve="CVE-2021-1", added="2021-11-03")),
                                today=TODAY)
        self.assertEqual([e["cve"] for e in out], ["CVE-2026-12345"])

    def test_항목_모양이_RSS_항목과_같다(self):
        e = watcher.parse_kev(kev(item()), today=TODAY)[0]
        self.assertEqual(e["link"], "https://nvd.nist.gov/vuln/detail/CVE-2026-12345")
        self.assertTrue(e["title"].startswith("[KEV] Example Gateway"))
        self.assertEqual(watcher.extract_cves(e), "CVE-2026-12345")

    def test_랜섬웨어_악용은_제목에_적는다(self):
        e = watcher.parse_kev(kev(item(ransom="Known")), today=TODAY)[0]
        self.assertIn("랜섬웨어", e["title"])

    def test_CVE_형식이_아니면_ID_와_링크를_비운다(self):
        e = watcher.parse_kev(kev(item(cve="CVE-2026-1/../x")), today=TODAY)[0]
        self.assertEqual(e["cve"], "")
        self.assertEqual(e["link"], "")

    def test_구조가_바뀌면_오류(self):
        with self.assertRaises(ValueError):
            watcher.parse_kev(b'{"items": []}', today=TODAY)
        with self.assertRaises(ValueError):
            watcher.parse_kev(b'[]', today=TODAY)

    def test_오늘_포함_14일만_받고_먼_미래는_거른다(self):
        out = watcher.parse_kev(kev(item(cve="CVE-2026-1001", added="2026-11-25"),
                                    item(cve="CVE-2026-1002", added="2026-11-24"),
                                    item(cve="CVE-2026-1003", added="2026-12-09"),
                                    item(cve="CVE-2026-1004", added="2026-12-10")), today=TODAY)
        self.assertEqual([e["cve"] for e in out], ["CVE-2026-1001", "CVE-2026-1003"])

    def test_빈_목록은_오류(self):
        with self.assertRaises(ValueError):
            watcher.parse_kev(kev(), today=TODAY)

    def test_전각_숫자_CVE_는_ID_로_쓰지_않는다(self):
        e = watcher.parse_kev(kev(item(cve="CVE-2026-１２３４")), today=TODAY)[0]
        self.assertEqual(e["cve"], "")
        self.assertEqual(watcher.extract_cves({"title": "CVE-2026-１２３４", "description": ""}), "")

    def test_짝_없는_서로게이트가_있어도_적재된다(self):
        raw = kev(item()).replace(b"Example Gateway Command", b"Example \\ud800 Command")
        e = watcher.parse_kev(raw, today=TODAY)[0]
        with tempfile.TemporaryDirectory() as d:
            conn = watcher.get_conn(Path(d) / "t.db")
            conn.execute("INSERT INTO advisories (source, entry_id, title, url) VALUES (?,?,?,?)",
                         ("KEV", e["cve"], e["title"], e["link"]))
            conn.close()

    def test_날짜가_이상한_항목은_건너뛴다(self):
        out = watcher.parse_kev(kev(item(added="soon"), item(cve="CVE-2026-2002")), today=TODAY)
        self.assertEqual([e["cve"] for e in out], ["CVE-2026-2002"])

    def test_날짜를_하나도_못_읽으면_오류(self):
        # 0건으로 넘기면 "14일 안에 추가분 없음"과 구분되지 않는다
        with self.assertRaises(ValueError):
            watcher.parse_kev(kev(item(added="soon")), today=TODAY)
        with self.assertRaises(ValueError):
            watcher.parse_kev(b'{"vulnerabilities": [{}]}', today=TODAY)


class KevScanTest(unittest.TestCase):
    """scan 이 KEV 를 RSS 와 같은 길로 적재하는지. 네트워크는 막는다."""

    def test_적재와_중복_제거(self):
        payload = kev(item(added=datetime.date.today().isoformat()))
        only_kev = {"KEV": watcher.SOURCES["KEV"]}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(watcher, "SOURCES", only_kev), \
                mock.patch.object(watcher, "fetch", return_value=payload), \
                mock.patch("builtins.print"):
            conn = watcher.get_conn(Path(d) / "t.db")
            rows, errors = watcher.scan(conn)
            self.assertEqual(errors, [])
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["source"], "KEV")
            rows2, _ = watcher.scan(conn)
            self.assertEqual(rows2, [])
            conn.close()


if __name__ == "__main__":
    unittest.main()
