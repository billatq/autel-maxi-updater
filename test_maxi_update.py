"""Replay Windows USBPcap requests and replies without opening a serial port."""
from pathlib import Path
import unittest

from compare_pcap import transfers
from maxi_update import exchange, live_plan, main, select_port, transfer
from types import SimpleNamespace
from unittest.mock import patch
from update_ts401 import steps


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


def fixture(name):
    path = Path("inspect", name)
    if not path.is_file():
        raise unittest.SkipTest(f"Local fixture missing: {path}")
    return path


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

    def load_stock(self):
        self.plan = live_plan(fixture("stock/TS401-stock.aut"), "stock")
        raw = list(transfers(fixture("ts401-run3.pcap"), 3, 1))
        # Drop the GUI's extra identity and redundant headers with no
        # intervening reply. Keep every E1 and subsequent retry.
        self.events = [event for i, event in enumerate(raw) if i >= 2 and not (
            event[1] == 3 and event[2].startswith(b"\xaa\x55\xc1") and raw[i+1][1] == 3)]

    def test_stock(self):
        self.load_stock()
        port = RecordedPort(self.events)
        log = []
        transfer(port, self.plan, lambda _: None, log.append)
        self.assertIsNone(next(port.events, None))
        self.assertIn("3456/3456 blocks acknowledged; 476 retries", log)

    def test_windows_firmware(self):
        plan = live_plan(fixture("TS401_GL_V5.61.bin"), "firmware")
        raw = list(transfers(fixture("ts401-firmware.pcap"), 3, 1))
        self.assertEqual(raw[6][2], raw[7][2])
        self.assertGreater(plan[2].timeout_ms * 1000, raw[8][0]-raw[6][0])
        # Skip GUI identity, second erase and unacknowledged extra headers.
        events = [event for i, event in enumerate(raw) if i >= 2 and i != 7 and not (
            event[1] == 3 and event[2].startswith(b"\xaa\x55\xc1") and raw[i+1][1] == 3)]
        port = RecordedPort(events)
        log = []
        transfer(port, plan, lambda _: None, log.append)
        self.assertIsNone(next(port.events, None))
        self.assertIn("124/124 blocks acknowledged; 51 retries", log)
        # No second erase or first header after an erase timeout.
        port = RecordedPort(events[:5] + [(0, 0x81, b"")])
        with self.assertRaisesRegex(ValueError, "erase program"):
            transfer(port, plan, lambda _: None, log.append)

    def test_programming(self):
        path = fixture("programming/TS401-programming.aut")
        with self.assertRaises(ValueError):
            live_plan(path, "stock")
        plan = live_plan(path, "programming")
        self.assertEqual(len(plan), 7030)
        self.assertEqual(b"".join(s.data[:-6] for s in plan[4:-1:2]), path.read_bytes()[5:])
        self.assertEqual(plan[-3].data, bytes.fromhex("aa55c100c06d00ae07ff"))
        self.assertEqual(plan[-2].data[-6:], bytes.fromhex("4ad5030068b8"))
        # Simulate the captured echo convention across the stock boundary.
        events = [(0, 3, plan[0].data), (0, 0x81, b"TS401"),
                  (0, 3, plan[1].data), (0, 0x81, bytes.fromhex("b49681000023")),
                  (0, 3, plan[2].data), (0, 0x81, bytes.fromhex("b49683000023"))]
        for header, body in zip(plan[3:-1:2], plan[4:-1:2], strict=True):
            events.extend([(0, 3, header.data), (0, 0x81, bytes.fromhex("b49682000023")),
                           (0, 3, body.data), (0, 0x81, b"\xb4\x96\x84"+body.data[-2:]+b"#")])
        events.extend([(0, 3, bytes.fromhex("aa55c3ff")), (0, 0x81, bytes.fromhex("b4968568b823"))])
        port = RecordedPort(events)
        transfer(port, plan, lambda _: None, lambda _: None)
        self.assertIsNone(next(port.events, None))

    def test_invalid_replies_stop_immediately(self):
        self.load_stock()
        for index, reply in [(1, b"TS101"), (3, b""), (5, b"\xb4\x96\x83"),
                             (7, bytes.fromhex("b49684000023")),
                             (9, bytes.fromhex("b49684c70123")), (len(self.events)-1, b"")]:
            with self.subTest(index=index):
                port = RecordedPort(self.events[:index] + [(0, 0x81, reply)])
                with self.assertRaises(ValueError):
                    transfer(port, self.plan, lambda _: None, lambda _: None)


if __name__ == "__main__":
    unittest.main()
