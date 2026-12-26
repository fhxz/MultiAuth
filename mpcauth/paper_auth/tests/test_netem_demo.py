import unittest
from unittest.mock import patch

from paper_auth.netem_demo import shape, shaped_bytes


class NetemTopologyTest(unittest.TestCase):
    @patch("paper_auth.netem_demo.subprocess.run")
    def test_destination_classes_split_rtt_and_select_link_rate(self, run):
        for source in range(4):
            with self.subTest(source=source):
                run.reset_mock()
                shape("isolated", source, 3, client_rtt=6, server_rtt=20, client_rate=80, server_rate=1500)
                commands = [c.args[0] for c in run.call_args_list]
                self.assertTrue(all(c[:4] == ["ip", "netns", "exec", "isolated"] for c in commands))
                destinations = [d for d in range(4) if d != source]
                self.assertEqual(len(commands), 1 + 3 * len(destinations))
                for index, dest in enumerate(destinations):
                    cls, delay, rule = commands[1 + 3 * index:4 + 3 * index]
                    client_link = source == 0 or dest == 0
                    self.assertEqual(cls[cls.index("rate")+1], "80mbit" if client_link else "1500mbit")
                    self.assertEqual(delay[-1], "3ms" if client_link else "10ms")
                    self.assertEqual(rule[-3:], [f"10.77.0.{dest+1}/32", "flowid", cls[cls.index("classid")+1]])

    @patch("paper_auth.netem_demo.subprocess.check_output")
    def test_htb_text_byte_counters(self, output):
        output.return_value = ("class htb 1:1 root leaf 8001: rate 100Mbit\n"
                               " Sent 12345 bytes 20 pkt (dropped 0, overlimits 0)\n"
                               "class htb 1:2 root leaf 8002: rate 2Gbit\n"
                               " Sent 0 bytes 0 pkt (dropped 0, overlimits 0)\n")
        self.assertEqual(shaped_bytes("qa-test", 2), 12345)
        for incomplete in ("", "class htb 1:1 root\n", output.return_value.split("class htb 1:2")[0]):
            output.return_value = incomplete
            with self.assertRaisesRegex(RuntimeError, "expected 2 HTB byte counters"):
                shaped_bytes("qa-test", 2)
