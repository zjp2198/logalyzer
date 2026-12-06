import json
import unittest

from logalyzer.parser import analyze, parse_line

ACCESS = (
    '203.0.113.7 - - [06/Dec/2026:10:15:32 +0800] "GET /index.html HTTP/1.1" 200 5123 "-" "curl/8.0" 0.042\n'
    '198.51.100.23 - - [06/Dec/2026:10:15:33 +0800] "POST /api/login HTTP/1.1" 401 128 "-" "curl/8.0" 0.310\n'
    '203.0.113.7 - - [06/Dec/2026:10:15:34 +0800] "GET /slow HTTP/1.1" 200 999 "-" "curl/8.0" 1.250\n'
)
SYSLOG = (
    "2026-12-06 10:15:32 INFO  app started\n"
    "2026-12-06T10:15:33Z ERROR db connection failed\n"
    "2026-12-06 10:15:34 WARNING disk 90% full\n"
)


class TestParseLine(unittest.TestCase):
    def test_access_log(self):
        r = parse_line(ACCESS.splitlines()[0])
        self.assertEqual(r.kind, "access")
        self.assertEqual(r.ip, "203.0.113.7")
        self.assertEqual(r.method, "GET")
        self.assertEqual(r.path, "/index.html")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.bytes, 5123)
        self.assertAlmostEqual(r.duration, 0.042)

    def test_syslog_levels(self):
        self.assertEqual(parse_line(SYSLOG.splitlines()[0]).level, "INFO")
        self.assertEqual(parse_line(SYSLOG.splitlines()[1]).level, "ERROR")
        self.assertEqual(parse_line(SYSLOG.splitlines()[2]).level, "WARN")

    def test_raw_line_kept(self):
        r = parse_line("something totally unstructured")
        self.assertEqual(r.kind, "raw")
        self.assertIsNone(r.level)


class TestAnalyze(unittest.TestCase):
    def test_mixed_log(self):
        s = analyze((ACCESS + SYSLOG).splitlines(keepends=True))
        self.assertEqual(s.total, 6)
        self.assertEqual(s.parsed, 6)
        self.assertEqual(s.unparsed, 0)
        self.assertEqual(s.by_status[200], 2)
        self.assertEqual(s.by_status[401], 1)
        self.assertEqual(s.by_ip["203.0.113.7"], 2)
        self.assertEqual(s.by_level["ERROR"], 1)
        self.assertEqual(s.total_bytes, 5123 + 128 + 999)
        self.assertEqual(s.slowest[0][1], "/slow")
        self.assertEqual(len(s.errors), 1)

    def test_json_round_trip(self):
        s = analyze(ACCESS.splitlines(keepends=True))
        d = json.loads(json.dumps(s.to_dict()))
        self.assertEqual(d["total_lines"], 3)
        self.assertEqual(d["by_status"]["200"], 2)


if __name__ == "__main__":
    unittest.main()
