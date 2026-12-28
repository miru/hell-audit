#!/usr/bin/python3 -I
"""webscan と portscan の遮断のスクリプト (hell-defense-ban) の、数え方、遮断の長さ、控えの試験。

nft と journald は使わず、時計と nft を差し替えて動かす。どこで動かしてもよい。
    tools/test-ban.py
"""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import pathlib
import sys
import tempfile
import unittest

# role の files に __pycache__ を残さない
sys.dont_write_bytecode = True
SCRIPT = pathlib.Path(__file__).resolve().parent.parent / \
    "ansible/roles/hell_defense_base/files/hell-defense-ban"
loader = importlib.machinery.SourceFileLoader("hell_defense_ban", str(SCRIPT))
loader.path = str(SCRIPT)
spec = importlib.util.spec_from_loader("hell_defense_ban", loader)
ban = importlib.util.module_from_spec(spec)
loader.exec_module(ban)

HOUR, DAY = 3600, 86400
START = 1_800_000_000
IP, IP2 = "11.22.33.44", "11.22.33.45"
CONF = {"source": "webscan", "window": 600, "ban_seconds": DAY, "repeat_ban_days": [3, 7], "repeat_forget_days": 30,
        "net_sources": 2, "limits": {"probe": 3, "trap": 1, "bad": 10, "waf": 3, "attack": 1},
        "slow_window": DAY, "slow_limits": {"probe": 3, "bad": 30, "notfound": 60, "net": 4}, "notfound_limit": 20,
        "ban_rules": ["probe_slow"],
        "allow_file": "/nonexistent"}
PORTSCAN = {"source": "portscan", "ban_seconds": DAY, "repeat_ban_days": [7, 30], "repeat_forget_days": 30,
            "allow_file": "/nonexistent"}


class Base(unittest.TestCase):
    kind, conf = ban.Webscan, CONF

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "bans.txt")
        self.t = START
        self.nft_ok = True
        self.start()

    def start(self, allow=(), **conf):
        """サービスを起動する (前の控えを読む)"""
        self.added, self.out = [], io.StringIO()
        ban.SOURCE = self.conf["source"]
        nets = [ban.ipaddress.ip_network(n) for n in allow]
        with contextlib.redirect_stdout(self.out):
            self.b = self.kind({**self.conf, **conf}, nets, self.nft, now=lambda: self.t, records=ban.Records(self.path))
            self.b.restore()

    def nft(self, name, elem, seconds):
        if self.nft_ok:
            self.added.append((name, str(elem), seconds))
        return self.nft_ok

    def wait(self, seconds):
        self.t += seconds
        self.b.expire()


class Webscan(Base):
    def hit(self, ip=IP, mark="trap", when=None, replay=False, uri="/x"):
        """1 回の要求。このとき足された遮断を返す"""
        self.added = []
        with contextlib.redirect_stdout(self.out):
            self.b.feed(f'{ip} {mark} 404 443 "GET {uri}"', self.t if when is None else when, replay)
        return self.added

    def slowly(self, uris, mark="probe", ip=IP, gap=HOUR, **kw):
        """間を空けた要求。足された遮断を全部返す"""
        out = []
        for uri in uris:
            self.wait(gap)
            out += self.hit(ip, mark, uri=uri, **kw)
        return out

    def watched(self):
        return [l for l in self.out.getvalue().splitlines() if l.startswith("[webscan watch]")]

    # --- 長さ
    def test_a_first_ban_has_the_base_length(self):
        self.assertEqual(self.hit(), [("ban4", IP, DAY)])
        self.assertIn(f"[webscan ban] SRC={IP} CLASS=trap HITS=1 SECONDS={DAY} TIMES=1\n", self.out.getvalue())

    def test_coming_back_makes_the_ban_longer_up_to_the_last_step(self):
        self.hit()
        for days, times, length in [(1, 2, 3), (3, 3, 7), (7, 4, 7)]:
            self.wait(days * DAY + HOUR)
            self.assertEqual(self.hit(), [("ban4", IP, length * DAY)])
            self.assertIn(f"SECONDS={length * DAY} TIMES={times}\n", self.out.getvalue())

    def test_ipv6_is_followed_by_its_64(self):
        self.hit("2a00:1:2:3::5")
        self.wait(DAY + HOUR)
        self.assertEqual(self.hit("2a00:1:2:3::9"), [("ban6", "2a00:1:2:3::", 3 * DAY)])

    def test_a_long_quiet_time_starts_over(self):
        self.hit()
        self.wait(DAY + 30 * DAY + HOUR)
        self.assertEqual(self.hit(), [("ban4", IP, DAY)])

    def test_the_threshold_does_not_change_for_a_repeater(self):
        self.hit()
        self.wait(DAY + HOUR)
        self.assertEqual(self.hit(mark="probe"), [])
        self.assertEqual(self.hit(mark="probe"), [])
        self.assertEqual(self.hit(mark="probe"), [("ban4", IP, 3 * DAY)])

    def test_no_steps_keeps_every_ban_the_same(self):
        self.start(repeat_ban_days=[])
        for _ in range(3):
            self.assertEqual(self.hit(), [("ban4", IP, DAY)])
            self.wait(DAY + HOUR)

    def test_a_ban_lifted_by_hand_does_not_count_as_a_repeat(self):
        self.hit()
        self.wait(DAY + HOUR)
        self.hit()                      # 3 日
        self.wait(HOUR)
        self.assertEqual(self.hit(), [])   # 外した直後は、これまでどおり数えない
        self.wait(DAY)                  # 期限の前に要求が届いた = 人が外した
        self.assertEqual(self.hit(), [("ban4", IP, DAY)])

    def test_a_range_is_never_extended(self):
        self.hit(IP)
        self.assertEqual(self.hit(IP2), [("ban4", IP2, DAY), ("ban4n", "11.22.33.0/24", DAY)])
        self.wait(DAY + HOUR)
        self.hit(IP)
        self.assertEqual(self.hit(IP2), [("ban4", IP2, 3 * DAY), ("ban4n", "11.22.33.0/24", DAY)])

    def test_a_failed_nft_is_not_remembered(self):
        self.nft_ok = False
        self.hit()
        self.nft_ok = True
        self.assertEqual(self.hit(), [("ban4", IP, DAY)])

    # --- 長い時間で数える
    def test_three_different_probes_in_a_day_are_banned(self):
        self.assertEqual(self.slowly(["/.env", "/.git/config", "/a.sql"]), [("ban4", IP, DAY)])
        self.assertIn(f"[webscan ban] SRC={IP} CLASS=probe HITS=3 RULE=probe_slow WINDOW={DAY} SECONDS={DAY} TIMES=1\n",
                      self.out.getvalue())

    def test_the_same_path_with_other_queries_is_one_path(self):
        self.assertEqual(self.slowly([f"/x?q={n}/etc/passwd" for n in range(20)]), [])
        self.assertEqual(self.slowly(["/.env"] * 20), [])

    def test_other_queries_in_ten_minutes_are_still_counted(self):
        self.assertEqual(self.slowly([f"/?q={n}/etc/passwd" for n in range(3)], gap=60), [("ban4", IP, DAY)])

    def test_probes_older_than_the_slow_window_are_forgotten(self):
        self.assertEqual(self.slowly(["/.env", "/a.sql", "/.git/x", "/.aws/x"], gap=13 * HOUR), [])

    def test_a_slow_ban_is_extended_only_after_new_probes(self):
        self.slowly(["/.env", "/.git/config", "/a.sql"])
        self.wait(DAY + 60)
        self.assertEqual(self.hit(mark="probe", uri="/b.sql"), [])      # 前の印は 0 に戻っている
        self.assertEqual(self.slowly(["/c.sql", "/d.sql"]), [("ban4", IP, 3 * DAY)])

    def test_the_journal_rebuilds_the_slow_count_after_a_restart(self):
        times = []
        for uri in ("/.env", "/.git/config"):
            self.wait(HOUR)
            self.hit(mark="probe", uri=uri)
            times.append((self.t, uri))
        self.start()
        for when, uri in times:
            self.assertEqual(self.hit(mark="probe", uri=uri, when=when, replay=True), [])
        self.wait(HOUR)
        self.assertEqual(self.hit(mark="probe", uri="/a.sql"), [("ban4", IP, DAY)])

    def test_the_journal_does_not_bring_back_marks_from_before_a_ban(self):
        times = []
        for uri in ("/.env", "/.git/config", "/a.sql"):
            self.wait(7 * HOUR)
            self.hit(mark="probe", uri=uri)
            times.append((self.t, uri))
        self.start(slow_window=7 * DAY)
        self.wait(DAY + HOUR)
        for when, uri in times:
            self.assertEqual(self.hit(mark="probe", uri=uri, when=when, replay=True), [])
        self.assertEqual(self.hit(mark="probe", uri="/b.sql"), [])

    def test_a_slow_rule_can_only_be_recorded(self):
        self.start(ban_rules=[])
        self.assertEqual(self.slowly(["/.env", "/.git/config", "/a.sql"]), [])
        self.assertEqual(self.watched(), [f"[webscan watch] SRC={IP} RULE=probe_slow COUNT=3 WINDOW={DAY} ALSO=no"])

    def test_slow_broken_requests_are_recorded_by_the_number_of_requests(self):
        self.assertEqual(self.slowly([""] * 40, mark="bad", gap=1800), [])
        self.assertEqual(self.watched(), [f"[webscan watch] SRC={IP} RULE=bad_slow COUNT=30 WINDOW={DAY} ALSO=no"])

    def test_sources_of_one_range_are_added_up_and_only_recorded(self):
        self.slowly(["/.env", "/.git/config"])
        self.assertEqual(self.slowly(["/a.sql", "/b.sql"], ip=IP2), [])
        self.assertEqual(self.watched(), [f"[webscan watch] SRC=11.22.33.0/24 RULE=net_slow COUNT=4 WINDOW={DAY}"])

    # --- 404
    def test_404_is_recorded_and_not_banned(self):
        self.assertEqual(self.slowly([f"/old-{n}.html" for n in range(20)], "notfound", gap=1), [])
        self.assertEqual(self.watched(), [f"[webscan watch] SRC={IP} RULE=notfound COUNT=20 WINDOW=600 ALSO=no"])

    def test_the_record_grows_by_doubling_not_by_every_request(self):
        self.slowly([f"/old-{n}.html" for n in range(500)], "notfound", gap=1)
        self.assertEqual([l.split()[4] for l in self.watched() if "RULE=notfound " in l],
                         ["COUNT=20", "COUNT=40", "COUNT=80", "COUNT=160"])
        self.assertEqual([l.split()[4] for l in self.watched() if "RULE=notfound_slow " in l],
                         ["COUNT=60", "COUNT=120", "COUNT=240", "COUNT=480"])

    def test_the_record_does_not_repeat_around_the_limit(self):
        self.slowly([f"/old-{n}.html" for n in range(200)], "notfound", gap=30)     # いつも 20 前後
        self.assertEqual(len([l for l in self.watched() if "RULE=notfound " in l]), 1)

    def test_one_broken_image_does_not_count(self):
        self.slowly(["/gone.png"] * 100, "notfound", gap=1)
        self.assertEqual(self.watched(), [])

    def test_the_record_says_if_the_source_also_probed(self):
        self.hit(mark="probe", uri="/.env")
        self.slowly([f"/old-{n}.html" for n in range(20)], "notfound", gap=1)
        self.assertTrue(self.watched()[0].endswith("ALSO=yes"))

    def test_404_is_not_added_to_the_marks_of_a_probe(self):
        self.hit(mark="probe", uri="/.env")
        self.hit(mark="probe", uri="/.git/x")
        self.assertEqual(self.hit(mark="notfound", uri="/old"), [])

    def test_a_404_ban_is_never_extended_and_not_counted_for_a_range(self):
        self.start(ban_rules=["notfound"])
        paths = [f"/old-{n}.html" for n in range(20)]
        for _ in range(3):
            self.assertEqual(self.slowly(paths, "notfound", gap=1), [("ban4", IP, DAY)])
            self.assertEqual(self.slowly(paths, "notfound", ip=IP2, gap=1), [("ban4", IP2, DAY)])
            self.wait(DAY + HOUR)
        self.assertIn(f"CLASS=notfound HITS=20 RULE=notfound WINDOW=600 SECONDS={DAY} TIMES=1\n", self.out.getvalue())
        # ほかの印の回数にも足さない
        self.assertEqual(self.hit(), [("ban4", IP, DAY)])

    def test_a_404_ban_does_not_erase_how_often_the_source_came_back(self):
        self.start(ban_rules=["notfound"])
        self.hit()
        self.wait(DAY + HOUR)
        self.slowly([f"/old-{n}.html" for n in range(20)], "notfound", gap=1)
        self.wait(DAY + HOUR)
        self.assertEqual(self.hit(), [("ban4", IP, 3 * DAY)])

    def test_a_restart_restores_a_404_ban_without_counting_it_for_a_range(self):
        self.start(ban_rules=["notfound"])
        self.slowly([f"/old-{n}.html" for n in range(20)], "notfound", gap=1)
        self.wait(HOUR)
        self.start(ban_rules=["notfound"])
        self.assertEqual(self.added, [("ban4", IP, 23 * HOUR)])
        self.assertEqual(self.hit(IP2), [("ban4", IP2, DAY)])

    def test_allowed_sources_with_404_are_not_reported(self):
        self.start(allow=[IP + "/32"])
        self.slowly([f"/old-{n}.html" for n in range(30)], "notfound", gap=1)
        self.assertNotIn("skip", self.out.getvalue())
        self.assertEqual(self.watched(), [])

    def test_reading_the_journal_again_does_not_repeat_the_record(self):
        for n in range(20):
            self.hit(mark="notfound", uri=f"/old-{n}.html", when=self.t + n, replay=True)
        self.assertEqual(self.hit(mark="notfound", uri="/new.html", when=self.t + 30), [])
        self.assertEqual(self.watched(), [])

    # --- あふれさせる相手
    def test_404_from_many_sources_do_not_push_out_probes(self):
        self.addCleanup(setattr, ban, "MAX_TRACKED", ban.MAX_TRACKED)
        ban.MAX_TRACKED = 50
        self.hit(mark="probe", uri="/.env")
        self.hit(mark="probe", uri="/.git/x", when=self.t + 1)
        for n in range(500):
            self.hit(f"11.{n // 250}.{n % 250}.1", "notfound", uri=f"/{n}")
        for rule in self.b.rules:
            self.assertLessEqual(rule.total, 50)
            self.assertEqual(rule.total, sum(len(e.values) for e in rule.items.values()))
        self.assertEqual(self.out.getvalue().count("[webscan error] too many"), 2)     # notfound と notfound_slow
        self.wait(HOUR)
        self.assertEqual(self.hit(mark="probe", uri="/a.sql"), [("ban4", IP, DAY)])

    def test_nothing_is_kept_after_the_windows(self):
        for mark in ("probe", "bad", "notfound", "waf"):
            self.hit(mark=mark)
        self.wait(DAY + HOUR)
        self.assertEqual([(len(r.items), r.total) for r in self.b.rules], [(0, 0)] * len(self.b.rules))

    # --- journald の行
    def entry(self, **change):
        e = {"MESSAGE": f'{IP} trap 404 443 "GET /x"', "_SYSTEMD_UNIT": "nginx.service",
             "SYSLOG_IDENTIFIER": "webscan", "__REALTIME_TIMESTAMP": str(START * 10**6), **change}
        return ban.parse_entry(ban.json.dumps(e).encode(), ban.JOURNAL["webscan"])

    def test_a_request_with_broken_utf8_is_read(self):
        # journalctl は、UTF-8 でない MESSAGE をバイトの列で出す。飛ばすと、\xff を足すだけで数えられずに済む
        raw = f'{IP} trap 404 443 "GET /x?'.encode() + b'\xff"'
        msg, when = self.entry(MESSAGE=list(raw))
        self.assertTrue(msg.startswith(f"{IP} trap 404 443 "))
        self.assertEqual(when, START)

    def test_a_long_request_is_read(self):
        msg, _ = self.entry(MESSAGE=f'{IP} trap 404 443 "GET /x?{"a" * 100_000}"')
        self.assertTrue(msg.startswith(f"{IP} trap 404 443 "))
        self.assertLessEqual(len(msg), ban.MAX_MESSAGE)

    def test_other_entries_are_left_alone(self):
        for change in ({"_SYSTEMD_UNIT": "evil.service"}, {"SYSLOG_IDENTIFIER": "x"}, {"MESSAGE": None},
                       {"MESSAGE": ["a", "b"]}, {"MESSAGE": [999]}, {"__REALTIME_TIMESTAMP": "x"}):
            self.assertIsNone(self.entry(**change), change)
        self.assertIsNone(ban.parse_entry(b"{", ban.JOURNAL["webscan"]))

    # --- 起動し直し
    def test_a_restart_restores_long_bans_and_ranges(self):
        self.hit(IP)
        self.wait(DAY + HOUR)
        self.hit(IP)
        self.hit(IP2)
        self.wait(2 * DAY)
        self.start()
        self.assertEqual(self.added, [("ban4", IP, DAY)])
        self.assertIn(f"[webscan restore] SRC={IP} REMAINING={DAY} SECONDS={3 * DAY}\n", self.out.getvalue())

    def test_a_restart_restores_a_range(self):
        self.hit(IP)
        self.hit(IP2)
        self.wait(HOUR)
        self.start()
        self.assertEqual(sorted(self.added), [("ban4", IP, 23 * HOUR), ("ban4", IP2, 23 * HOUR),
                                              ("ban4n", "11.22.33.0/24", 23 * HOUR)])

    def test_a_restart_keeps_counting_the_sources_of_a_range(self):
        self.hit(IP)
        self.start()
        self.assertEqual(self.hit(IP2), [("ban4", IP2, DAY), ("ban4n", "11.22.33.0/24", DAY)])

    def test_a_restart_remembers_a_ban_that_is_over(self):
        self.hit()
        self.wait(DAY + HOUR)
        self.start()
        self.assertEqual(self.added, [])
        self.assertEqual(self.hit(), [("ban4", IP, 3 * DAY)])

    def test_reading_the_journal_again_does_not_add_or_extend(self):
        self.hit()
        self.wait(HOUR)
        self.start()
        self.assertEqual(self.hit(when=START - 5, replay=True), [])
        self.assertEqual(self.hit(when=START, replay=True), [])
        self.wait(DAY)
        self.start()
        self.assertEqual(self.hit(when=START, replay=True), [])

    def test_without_records_the_journal_restores_a_ban(self):
        self.t += HOUR
        self.assertEqual(self.hit(when=START, replay=True), [("ban4", IP, 23 * HOUR)])
        self.assertIn(f"[webscan restore] SRC={IP} REMAINING={23 * HOUR} SECONDS={DAY}\n", self.out.getvalue())

    def test_an_address_allowed_later_is_not_restored(self):
        self.hit(IP)
        self.hit(IP2)
        self.start(allow=[IP + "/32"])
        self.assertEqual(self.added, [("ban4", IP2, DAY)])

    def test_shorter_settings_shorten_restored_bans(self):
        self.hit()
        self.wait(DAY + HOUR)
        self.hit()                      # 3 日
        self.start(repeat_ban_days=[])
        self.assertEqual(self.added, [("ban4", IP, DAY)])

    def test_a_ban_lifted_by_hand_stays_lifted_after_a_restart(self):
        self.hit(IP)
        self.hit(IP2)
        self.hit("2a00:1:2:3::5")
        held = {"ban4": [IP2], "ban6": ["2a00:1:2:3::"], "ban4n": ["11.22.33.0/24"]}
        self.b.forget_lifted(held.get)
        self.start()
        self.assertEqual(sorted(a[1] for a in self.added), ["11.22.33.0/24", IP2, "2a00:1:2:3::"])
        # journald を読み直しても、外す前の要求では戻さない
        self.assertEqual(self.hit(IP, when=START, replay=True), [])
        # 外したあとの要求は、1 回目として数える
        self.wait(5)
        self.assertEqual(self.hit(IP), [("ban4", IP, DAY)])

    def test_a_lift_is_remembered_across_two_restarts_without_steps(self):
        self.start(repeat_ban_days=[])
        self.hit()
        self.b.forget_lifted(lambda name: [])
        self.wait(HOUR)
        self.start(repeat_ban_days=[])
        self.wait(1)
        self.b.forget_lifted(lambda name: [])
        self.start(repeat_ban_days=[])
        self.assertEqual(self.added, [])
        self.assertEqual(self.hit(when=START, replay=True), [])

    def test_a_lifted_range_does_not_come_back_from_its_old_sources(self):
        self.hit(IP)
        self.hit(IP2)
        self.b.forget_lifted({"ban4": [IP, IP2], "ban6": [], "ban4n": []}.get)
        self.start()
        self.wait(5)
        self.assertEqual(self.hit("11.22.33.46"), [("ban4", "11.22.33.46", DAY)])

    def test_a_missing_table_is_not_a_lift(self):
        self.hit()
        self.b.forget_lifted(lambda name: None)
        self.start()
        self.assertEqual(self.added, [("ban4", IP, DAY)])

    def test_a_ban_that_is_over_is_not_a_lift(self):
        self.hit()
        self.wait(DAY + HOUR)
        self.b.forget_lifted(lambda name: [])
        self.start()
        self.assertEqual(self.hit(), [("ban4", IP, 3 * DAY)])

    def test_the_elements_of_a_set_are_read_from_nft_json(self):
        out = """{"nftables": [{"metainfo": {}}, {"set": {"name": "ban4n", "elem": [
            {"elem": {"val": {"prefix": {"addr": "11.22.33.0", "len": 24}}, "timeout": 9, "expires": 8}},
            {"elem": {"val": "11.22.33.44", "timeout": 9, "expires": 8}}, "11.22.33.45"]}}]}"""
        self.assertEqual(ban.parse_set(out), ["11.22.33.0/24", IP, IP2])
        self.assertEqual(ban.parse_set('{"nftables": [{"set": {"name": "ban4"}}]}'), [])
        self.assertIsNone(ban.parse_set("{}"))
        self.assertIsNone(ban.parse_set("x"))

    # --- 控え
    def test_broken_records_are_skipped_and_reported(self):
        self.hit()
        with open(self.path, "ab") as fh:
            fh.write(b"\xff\xfe\n10.0.0.1 1 1800000000 1800086400\n8.8.0.0/16 1 1800000000 1800086400\n"
                     b"8.8.8.8 x y z\n8.8.8.8 1 1800000000 99999999999\n8.8.4.4 1")
        self.start()
        self.assertEqual(self.added, [("ban4", IP, DAY)])
        self.assertIn("[webscan error] ignored 6 records", self.out.getvalue())
        self.hit("8.8.8.8")             # 書きかけの最後の行に続けて書かない
        self.start()
        self.assertEqual(sorted(a[1] for a in self.added), [IP, "8.8.8.8"])

    def test_records_do_not_grow_forever(self):
        self.addCleanup(setattr, ban, "MAX_RECORDS", ban.MAX_RECORDS)
        ban.MAX_RECORDS = 50
        for n in range(400):
            self.hit(f"11.{n // 250}.{n % 250}.1")
        self.assertLessEqual(len(self.b.records.items), 50)
        with open(self.path) as fh:
            self.assertLessEqual(len(fh.readlines()), 200)
        self.start()
        self.assertEqual(len(self.added), 50)
        self.assertEqual(self.added[-1][1], "11.1.149.1")

    def test_old_records_are_dropped(self):
        self.hit()
        self.wait(32 * DAY)
        self.assertEqual(len(self.b.records.items), 0)

    def test_it_still_bans_when_the_records_cannot_be_written(self):
        self.path = os.path.join(self.dir.name, "none", "bans.txt")
        self.start()
        self.assertEqual(self.hit(), [("ban4", IP, DAY)])
        self.assertIn("[webscan error] cannot write the records", self.out.getvalue())

    # --- 設定
    def test_a_request_before_the_ban_is_restored_does_not_shorten_it(self):
        self.hit()
        self.wait(DAY + HOUR)
        self.hit()
        self.t += 2 * DAY
        self.start()        # 表が空のあいだに届いた要求を、あとから読む
        self.assertEqual(self.hit(when=self.t - 5, replay=True), [])
        self.assertEqual(self.b.records.items[ban.ipaddress.ip_address(IP)][0], 2)

    def test_a_ban_shortened_by_the_settings_ends_at_the_shorter_time(self):
        self.hit()
        self.wait(DAY + HOUR)
        self.hit()
        self.start(repeat_ban_days=[1])
        self.wait(DAY + HOUR)
        self.hit()
        self.assertIn("TIMES=3", self.out.getvalue())

    def test_the_configuration_is_checked(self):
        path = os.path.join(self.dir.name, "webscan.json")

        def load(**change):
            with open(path, "w", encoding="utf-8") as fh:
                ban.json.dump({**CONF, **change}, fh)
            return ban.load_config(path)

        self.assertEqual(load(), CONF)
        self.assertEqual(load(repeat_ban_days=[]), {**CONF, "repeat_ban_days": []})
        for bad in ({"repeat_ban_days": [0]}, {"repeat_ban_days": [7, 3]}, {"repeat_ban_days": "x"},
                    {"repeat_ban_days": [31]}, {"repeat_ban_days": [True]}, {"repeat_ban_days": [1] * 11},
                    {"repeat_ban_days": [3], "ban_seconds": 4 * DAY},
                    {"ban_rules": ["net_slow"]}, {"ban_rules": "x"}, {"ban_rules": [["x"]]}, {"slow_limits": {"probe": 3}},
                    {"slow_window": 60}, {"slow_window": 8 * DAY}, {"notfound_limit": 0},
                    {"repeat_forget_days": 0}, {"repeat_forget_days": 366}, {"ban_seconds": 1}):
            with self.assertRaises(ValueError, msg=bad):
                load(**bad)
        for bad in ({"source": "x"}, {"limits": {}}, {"allow_file": "x"}):
            with self.assertRaises(ValueError, msg=bad):
                load(**bad)
        with open(path, "w", encoding="utf-8") as fh:
            ban.json.dump(PORTSCAN, fh)
        self.assertEqual(ban.load_config(path), PORTSCAN)


class Portscan(Base):
    """1 回目の遮断は nftables の規則が入れている。スクリプトは、控えに書き、2 回目から延ばす。"""
    kind, conf = ban.Portscan, PORTSCAN

    def hit(self, ip=IP, stage="ban", when=None, replay=False):
        """nftables の規則が遮断したときの、カーネルの 1 行。このとき入れ直した遮断を返す"""
        self.added = []
        with contextlib.redirect_stdout(self.out):
            self.b.feed(f"[nft portscan {stage}] IN=eth0 OUT= MAC=aa:bb SRC={ip} DST=11.22.99.1 LEN=44 TOS=0x00 "
                        "PROTO=TCP SPT=1 DPT=23 SYN URGP=0 ", self.t if when is None else when, replay)
        return self.added

    def test_the_first_ban_is_left_to_nftables(self):
        self.assertEqual(self.hit(), [])
        self.assertIn(f"[portscan ban] SRC={IP} SECONDS={DAY} TIMES=1\n", self.out.getvalue())

    def test_coming_back_makes_the_ban_longer(self):
        self.hit()
        for days, times, length in [(1, 2, 7), (7, 3, 30), (30, 4, 30)]:
            self.wait(days * DAY + HOUR)
            self.assertEqual(self.hit(), [("ban4", IP, length * DAY)])
            self.assertIn(f"[portscan ban] SRC={IP} SECONDS={length * DAY} TIMES={times}\n", self.out.getvalue())

    def test_two_lines_of_one_ban_are_one(self):
        self.hit()
        self.wait(DAY + HOUR)
        self.hit()
        self.wait(1)
        self.assertEqual(self.hit(), [])
        self.assertEqual(self.b.records.items[ban.ipaddress.ip_address(IP)][0], 2)

    def test_a_ban_lifted_by_hand_starts_over(self):
        self.hit()
        self.wait(DAY + HOUR)
        self.hit()
        self.wait(2 * DAY)
        self.assertEqual(self.hit(), [])
        self.assertIn(f"[portscan ban] SRC={IP} SECONDS={DAY} TIMES=1\n", self.out.getvalue().split("TIMES=2")[1])

    def test_a_range_is_recorded_but_not_extended(self):
        for _ in range(3):
            self.assertEqual(self.hit(stage="net"), [])
            self.assertIn(f"[portscan net] SRC=11.22.33.0/24 SECONDS={DAY}\n", self.out.getvalue())
            self.wait(DAY + HOUR)

    def test_a_slow_ipv6_scan_counts_as_the_same_source(self):
        self.assertEqual(self.hit("2a00:0001:0002:0003:0000:0000:0000:0005", "net"), [("ban6", "2a00:1:2:3::", DAY)])
        self.wait(DAY + HOUR)
        self.assertEqual(self.hit("2a00:0001:0002:0003:0000:0000:0000:0009"), [("ban6", "2a00:1:2:3::", 7 * DAY)])

    def test_a_restart_restores_bans_and_ranges(self):
        self.hit()
        self.hit("11.22.44.5", "net")
        self.wait(HOUR)
        self.start()
        self.assertEqual(self.added, [("ban4", IP, 23 * HOUR), ("ban4n", "11.22.44.0", 23 * HOUR)])
        self.assertIn(f"[portscan restore] SRC=11.22.44.0/24 REMAINING={23 * HOUR} SECONDS={DAY}\n", self.out.getvalue())

    def test_a_line_before_the_ban_is_restored_does_not_shorten_it(self):
        self.hit()
        self.wait(DAY + HOUR)
        self.hit()
        self.t += 2 * DAY
        self.start()
        self.assertEqual(self.hit(when=self.t - 5, replay=True), [])

    def test_a_ban_made_while_stopped_is_read_from_the_journal(self):
        self.t += HOUR
        self.assertEqual(self.hit(when=START, replay=True), [("ban4", IP, 23 * HOUR)])
        self.assertEqual(self.hit("11.22.44.5", "net", when=START, replay=True), [("ban4n", "11.22.44.0", 23 * HOUR)])
        self.start()
        self.assertEqual(self.hit(when=START, replay=True), [])

    def test_a_lifted_ban_stays_lifted_after_a_restart(self):
        self.hit()
        self.hit("11.22.44.5", "net")
        self.b.forget_lifted({"ban4": [], "ban6": [], "ban4n": ["11.22.44.0"]}.get)
        self.start()
        self.assertEqual(self.added, [("ban4n", "11.22.44.0", DAY)])
        self.assertEqual(self.hit(when=START, replay=True), [])

    def test_other_lines_and_addresses_are_left_alone(self):
        self.start(allow=["11.22.55.0/24"])
        for line in ("[nft portscan net]", "[UFW BLOCK] IN=eth0 SRC=11.22.33.44 DST=1.1.1.1 ",
                     "x [nft portscan ban] IN=eth0 SRC=11.22.33.44 DST=1.1.1.1 ",
                     "[nft portscan ban] IN=eth0 SRC=SECRET DST=1.1.1.1 "):
            self.b.feed(line, self.t, False)
        self.hit("192.168.1.5")
        self.hit("11.22.55.5")
        self.hit("11.22.55.5", "net")
        self.assertEqual(len(self.b.records.items), 0)


if __name__ == "__main__":
    unittest.main()
