"""Client config (Config\\pen) parsing and redirect."""

import tempfile
import unittest
from pathlib import Path

from odigo_server import clientconfig as cc

SAMPLE = [
    ("Network.OdigoRTServer", b"fet.odigo.com"),
    ("Network.OdigoRTServerIp", b"216.33.42.72"),
    ("Network.OdigoRTServerAlt", b"fetalt.odigo.com"),
    ("Network.OdigoRTServerAltIp", b"216.33.42.72"),
    ("Network.OdigoPort", b"2562"),
    ("Network.OdigoTcpPort", b"80"),
    ("Other.Binary", bytes(range(0, 40))),
]


class TestPenFormat(unittest.TestCase):
    def test_roundtrip(self):
        data = cc.serialize(SAMPLE)
        self.assertEqual(cc.parse(data), SAMPLE)
        self.assertEqual(cc.serialize(cc.parse(data)), data)

    def test_count_is_u16_le(self):
        self.assertEqual(cc.serialize(SAMPLE)[:2], bytes([len(SAMPLE), 0]))

    def test_trailing_bytes_rejected(self):
        with self.assertRaises(ValueError):
            cc.parse(cc.serialize(SAMPLE) + b"x")

    def test_redirect_changes_only_server_keys(self):
        out = dict(cc.redirect(SAMPLE, "127.0.0.1"))
        for k in cc.HOST_KEYS:
            self.assertEqual(out[k], b"127.0.0.1")
        self.assertEqual(out["Network.OdigoPort"], b"2562")
        self.assertEqual(out["Other.Binary"], bytes(range(0, 40)))

    def test_redirect_ports(self):
        out = dict(cc.redirect(SAMPLE, "10.0.0.5", port=9000, tcp_port=9001))
        self.assertEqual(out["Network.OdigoPort"], b"9000")
        self.assertEqual(out["Network.OdigoTcpPort"], b"9001")

    def test_unknown_key_is_an_error(self):
        with self.assertRaises(KeyError):
            cc.set_values(SAMPLE, {"No.Such.Key": "x"})


class TestCli(unittest.TestCase):
    def test_redirect_backup_restore(self):
        with tempfile.TemporaryDirectory() as d:
            pen = Path(d) / "pen"
            original = cc.serialize(SAMPLE)
            pen.write_bytes(original)
            self.assertEqual(cc.main([str(pen), "redirect", "127.0.0.1"]), 0)
            self.assertEqual(dict(cc.parse(pen.read_bytes()))["Network.OdigoRTServerIp"],
                             b"127.0.0.1")
            self.assertEqual((Path(d) / "pen.bak").read_bytes(), original)
            self.assertEqual(cc.main([str(pen), "restore"]), 0)
            self.assertEqual(pen.read_bytes(), original)

    def test_second_redirect_keeps_first_backup(self):
        with tempfile.TemporaryDirectory() as d:
            pen = Path(d) / "pen"
            original = cc.serialize(SAMPLE)
            pen.write_bytes(original)
            cc.main([str(pen), "redirect", "127.0.0.1"])
            cc.main([str(pen), "redirect", "192.168.1.9"])
            self.assertEqual((Path(d) / "pen.bak").read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
