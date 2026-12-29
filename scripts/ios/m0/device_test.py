"""Synthetic data only. No devicectl, devices or signals."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import device
from exit_witness import witness


class FaultGate(unittest.TestCase):
    arm = b"123 12345678-1234-1234-1234-123456789ABC"
    host = {"executable": "/app/A/NodalRoute.app/NodalRoute", "processIdentifier": 120}
    provider = {"executable": "/app/A/NodalRoute.app/PlugIns/PacketTunnel.appex/PacketTunnel",
                "processIdentifier": 123}

    def test_exit_requires_nonce_and_allowed_socket_peer(self):
        check = witness("qa.invalid", ["192.0.2.42", "2001:db8::42"])
        nonce = str(device.uuid.uuid4())
        env = {"HTTP_HOST": nonce+".qa.invalid", "REMOTE_ADDR": "192.0.2.42", "wsgi.url_scheme": "https",
               "REQUEST_METHOD": "GET", "PATH_INFO": "/.well-known/nodalroute"}
        def reply(**change):
            status = []
            body = check(dict(env, **change), lambda code, headers: status.append(code))
            return status[0], body[0]
        self.assertEqual(reply(), ("200 OK", nonce.encode()))
        self.assertEqual(reply(REMOTE_ADDR="2001:db8::42"), ("200 OK", nonce.encode()))
        for delta in [{"REMOTE_ADDR": "192.0.2.1"}, {"HTTP_X_FORWARDED_FOR": "192.0.2.42"},
                      {"HTTP_HOST": nonce + ".qa.invalid.evil"}, {"wsgi.url_scheme": "http"},
                      {"PATH_INFO": "/"}, {"QUERY_STRING": "extra"}, {"REQUEST_METHOD": "POST"}]:
            self.assertEqual(reply(**delta), ("403 Forbidden", b""))

    def test_delivery_matches_only_current_launch(self):
        run = device.uuid.uuid4()
        prefix = str(run).upper().encode() + b" "
        with TemporaryDirectory() as directory, patch.object(device, "copy") as copy:
            for data in (prefix + b"passed", prefix + b"failed-send"):
                copy.side_effect = lambda *args: Path(args[-1]).write_bytes(data)
                self.assertEqual(device.delivery_status("fake", Path(directory), run), data.split()[1].decode())
                with self.assertRaises(SystemExit):
                    device.delivery_status("fake", Path(directory), device.uuid.uuid4())
            for data in (b"passed", prefix + b"passed extra", prefix + b"passed\n"):
                copy.side_effect = lambda *args: Path(args[-1]).write_bytes(data)
                with self.assertRaises(SystemExit):
                    device.delivery_status("fake", Path(directory), run)

    def test_unique_embedded_process(self):
        self.assertEqual(device.extension_pid(self.arm, [self.host, self.provider]), 123)
        other = dict(self.provider, executable=self.provider["executable"].replace("/A/", "/B/"))
        for processes in ([self.host], [self.provider], [self.host, other],
                          [self.host, self.provider, self.provider],
                          [self.host, dict(self.provider, processIdentifier=456)]):
            with self.assertRaises(SystemExit):
                device.extension_pid(self.arm, processes)

    def test_missing_or_changed_authorization(self):
        for data in (b"", b"123", self.arm.replace(b"123 ", b"1 "), self.arm + b"\n"):
            with self.assertRaises(SystemExit):
                device.extension_pid(data, [self.host, self.provider])
        with TemporaryDirectory() as directory, patch.object(device, "copy") as copy, \
                patch.object(device, "subprocess") as commands:
            for result in (b"ready", b"armed 1 2"):
                items = iter([self.arm, result, self.arm.replace(b"123 ", b"444 ")])
                copy.side_effect = lambda *args: Path(args[-1]).write_bytes(next(items))
                with self.assertRaises(SystemExit):
                    device.terminate_test_extension("fake", Path(directory))
                commands.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
