import tempfile
import unittest
from pathlib import Path

from odigo_server import clientconfig as cc

SAMPLE = [("Network.OdigoRTServer", b"fet.odigo.com"), ("Network.OdigoRTServerIp", b"216.33.42.72"),
          ("Network.OdigoRTServerAlt", b"a"), ("Network.OdigoRTServerAltIp", b"1.1.1.1"),
          ("Network.OdigoPort", b"2562"), ("Network.OdigoTcpPort", b"80"),
          ("Binary.Value", bytes(range(40)))]


class TestClientConfig(unittest.TestCase):
    def test_round_trip(self):
        data = cc.serialize(SAMPLE)
        self.assertEqual(cc.parse(data), SAMPLE)
        self.assertEqual(data[:2], bytes([len(SAMPLE), 0]))

    def test_trailing_bytes_rejected(self):
        with self.assertRaises(ValueError):
            cc.parse(cc.serialize(SAMPLE) + b"x")

    def test_redirect_changes_only_server_keys(self):
        out = dict(cc.redirect(SAMPLE, "127.0.0.1", port=9000))
        self.assertEqual([out[k] for k in cc.HOST_KEYS], [b"127.0.0.1"] * 4)
        self.assertEqual((out["Network.OdigoPort"], out["Network.OdigoTcpPort"]), (b"9000", b"80"))
        self.assertEqual(out["Binary.Value"], bytes(range(40)))

    def test_redirect_needs_the_keys(self):
        with self.assertRaises(KeyError):
            cc.redirect([("Other", b"x")], "127.0.0.1")

    def test_cli_backup_and_restore(self):
        with tempfile.TemporaryDirectory() as d:
            pen = Path(d, "pen")
            pen.write_bytes(cc.serialize(SAMPLE))
            cc.main([str(pen), "redirect", "127.0.0.1"])
            cc.main([str(pen), "redirect", "10.0.0.2"])  # must not overwrite the backup
            self.assertEqual(dict(cc.parse(pen.read_bytes()))["Network.OdigoRTServerIp"], b"10.0.0.2")
            cc.main([str(pen), "restore"])
            self.assertEqual(cc.parse(pen.read_bytes()), SAMPLE)


if __name__ == "__main__":
    unittest.main()
