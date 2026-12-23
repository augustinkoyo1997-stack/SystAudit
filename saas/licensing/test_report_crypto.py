import base64
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.test import SimpleTestCase, override_settings

from .report_crypto import (
    ReportDecryptionError,
    decrypt_report_sections,
    encrypted_reports_required,
)

SECTIONS = {
    "summary": {"high": 1},
    "findings": [{"id": "firewall"}],
    "recommendations": [],
}
AAD_PREFIX = b"sysaudit-report-v1:"


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _envelope(public_key, device_id, sections=SECTIONS):
    """Reproduit le format du client : c'est le contrat client / serveur."""
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(
        nonce,
        json.dumps(sections).encode("utf-8"),
        AAD_PREFIX + device_id.encode("utf-8"),
    )
    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {
        "v": 1,
        "encrypted_key": _b64(encrypted_key),
        "nonce": _b64(nonce),
        "encrypted_report": _b64(ciphertext),
    }


class ReportCryptoTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )

    def _envelope(self, device_id="dev-1"):
        return _envelope(self.private_key.public_key(), device_id)

    def test_roundtrip(self):
        result = decrypt_report_sections(
            self._envelope(), "dev-1", private_key=self.private_key
        )
        self.assertEqual(result, SECTIONS)

    def test_other_device_is_refused(self):
        with self.assertRaises(ReportDecryptionError):
            decrypt_report_sections(
                self._envelope(), "dev-2", private_key=self.private_key
            )

    def test_tampered_ciphertext_is_refused(self):
        envelope = self._envelope()
        raw = bytearray(base64.b64decode(envelope["encrypted_report"]))
        raw[0] ^= 1
        envelope["encrypted_report"] = _b64(bytes(raw))

        with self.assertRaises(ReportDecryptionError):
            decrypt_report_sections(envelope, "dev-1", private_key=self.private_key)

    def test_unsupported_version_is_refused(self):
        envelope = self._envelope()
        envelope["v"] = 2

        with self.assertRaises(ReportDecryptionError):
            decrypt_report_sections(envelope, "dev-1", private_key=self.private_key)

    def test_garbage_is_refused(self):
        garbage = [
            None,
            "texte",
            {},
            {"v": 1},
            {"v": 1, "encrypted_key": "!!", "nonce": "!!", "encrypted_report": "!!"},
        ]
        for value in garbage:
            with self.subTest(value=value):
                with self.assertRaises(ReportDecryptionError):
                    decrypt_report_sections(
                        value, "dev-1", private_key=self.private_key
                    )

    def test_key_is_read_from_settings(self):
        pem = self.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        with override_settings(REPORT_PRIVATE_KEY_B64=_b64(pem)):
            result = decrypt_report_sections(self._envelope(), "dev-1")
        self.assertEqual(result, SECTIONS)

    def test_missing_server_key_is_refused(self):
        with override_settings(REPORT_PRIVATE_KEY_B64=""):
            with self.assertRaises(ReportDecryptionError):
                decrypt_report_sections(self._envelope(), "dev-1")

    def test_required_flag(self):
        with override_settings(REQUIRE_ENCRYPTED_REPORTS=True):
            self.assertTrue(encrypted_reports_required())
        with override_settings(REQUIRE_ENCRYPTED_REPORTS=False):
            self.assertFalse(encrypted_reports_required())