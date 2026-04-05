import unittest

from sdk.hardware.protocol import DeviceProtocolError, decode_message, is_json_message


class ProtocolParsingTests(unittest.TestCase):
    def test_is_json_message_rejects_firmware_logs(self):
        self.assertFalse(is_json_message(b"[HumanLink] Firmware v0.3 starting\n"))
        self.assertFalse(is_json_message(b"Fingerprint matched: slot=1 score=104\n"))

    def test_is_json_message_accepts_protocol_json(self):
        self.assertTrue(is_json_message(b'{"status":"ok","protocol":"0.3"}\n'))

    def test_decode_message_rejects_non_protocol_log_lines(self):
        with self.assertRaises(DeviceProtocolError):
            decode_message(b"[HumanLink] Risk   : unknown\n")


if __name__ == "__main__":
    unittest.main()
