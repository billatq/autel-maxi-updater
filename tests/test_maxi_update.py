"""Offline tests for port selection, update transfers and the CSV builder."""
import unittest
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from build_database import build
from formats import PAYLOAD_HASHES, TAG
from maxi_update import main, select_port
from protocol import exchange, steps, transfer


class RecordedPort:
    in_waiting = 0

    def __init__(self, packets):
        self.events = iter(packets)

    def write(self, data):
        _, ep, expected = next(self.events)
        if ep != 3 or data != expected:
            raise AssertionError(f"Unexpected TX: {data[:10].hex()}")
        return len(data)

    def read(self, size):
        _, ep, data = next(self.events)
        if ep != 0x81 or len(data) > size:
            raise AssertionError("Unexpected read")
        return data


class DiscoveryTest(unittest.TestCase):
    def test_platform_port_names(self):
        for name in ("COM8", "/dev/ttyACM0", "/dev/cu.usbmodem123"):
            candidate = SimpleNamespace(device=name, vid=0x0483, pid=0x5740)
            unknown = SimpleNamespace(device="other", vid=None, pid=None)
            self.assertEqual(select_port([candidate, unknown, candidate]), name)

    def test_no_match_or_ambiguous(self):
        with self.assertRaisesRegex(ValueError, "No STM32"):
            select_port([SimpleNamespace(device="COM1", vid=0x0483, pid=0x5720)])
        with self.assertRaisesRegex(ValueError, "Multiple STM32"):
            select_port([SimpleNamespace(device=p, vid=0x0483, pid=0x5740) for p in ("COM8", "COM9")])

    @patch("serial.tools.list_ports.comports")
    @patch("serial.Serial")
    def test_manual_identity(self, serial, enumerate_ports):
        port = serial.return_value.__enter__.return_value
        port.in_waiting = 0
        port.write.return_value = 3
        port.read.return_value = b"TS401"
        main(["--port", "COM12", "--identify"])
        enumerate_ports.assert_not_called()
        self.assertEqual(serial.call_args.args, ("COM12", 115200))
        port.write.assert_called_once_with(b"\xaa\x55\xc9")
        port.read.assert_called_once_with(5)


class MaxiUpdateTest(unittest.TestCase):
    def test_wrong_identity_stops_before_selection(self):
        port = RecordedPort([(0, 3, b"\xaa\x55\xc9"), (0, 0x81, b"TS101")])
        with self.assertRaisesRegex(ValueError, "identify"):
            transfer(port, list(steps(b"test")))

    def test_bad_trailer_echo(self):
        body = list(steps(b"test"))[4]
        port = RecordedPort([(0, 3, body.data), (0, 0x81, bytes.fromhex("b49684000123"))])
        with self.assertRaisesRegex(ValueError, "wrong trailer echo"):
            exchange(port, body, body.data[-2:])

    def test_short_block_after_index_wrap(self):
        plan = list(steps(bytes(256 * 2048) + b"\xff\x02"))
        self.assertEqual(plan[-3].data, bytes.fromhex("aa55c1000008000800ff"))
        self.assertEqual(plan[-2].data, bytes.fromhex("ff02010100000000"))

    def test_firmware_target(self):
        plan = list(steps(bytes(252720), firmware=True))
        self.assertEqual(plan[1].data, bytes.fromhex("aa55c00102030405ff"))
        self.assertEqual(plan[2].data, bytes.fromhex("aa55c200400008f2ff"))
        self.assertEqual(plan[2].timeout_ms, 30000)
        self.assertEqual(plan[3].data, bytes.fromhex("aa55c1004000080608ff"))
        self.assertEqual(plan[-3].data, bytes.fromhex("aa55c1001804083603ff"))

    def test_retry_body_repeats_header(self):
        plan = list(steps(b"test"))
        events = []
        for index, reply in [(0, b"TS401"), (1, 0x81), (2, 0x83), (3, 0x82),
                             (4, 0xe1), (3, 0x82), (4, 0x84), (5, 0x85)]:
            if isinstance(reply, int):
                reply = bytes([0xb4, 0x96, reply, 0, 0, 0x23])
            events.extend([(0, 3, plan[index].data), (0, 0x81, reply)])
        port = RecordedPort(events)
        transfer(port, plan, lambda _: None, lambda _: None)
        self.assertIsNone(next(port.events, None))
        for index in (1, 3, 5, 7, 9, 15):
            with self.subTest(timeout=index):
                port = RecordedPort(events[:index] + [(0, 0x81, b"")])
                with self.assertRaises(ValueError):
                    transfer(port, plan, lambda _: None, lambda _: None)

    def test_database(self):
        stock = Path("TS401_V5.61.aut")
        if not stock.is_file():
            self.skipTest("Requires the original TS401_V5.61.aut")
        blob, count = build(stock, Path(__file__).resolve().parents[1] / "database.csv")
        self.assertEqual(count, 205)
        self.assertTrue(blob.startswith(TAG))
        self.assertEqual(sha256(blob[len(TAG):]).hexdigest(), PAYLOAD_HASHES["programming-sorted"])


if __name__ == "__main__":
    unittest.main()
