import base64
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.test import override_settings

from .models import AuditReport
from .tests import AuditReportAPITests

AAD_PREFIX = b"sysaudit-report-v1:"


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _envelope(public_key, device_id, sections):
    """Meme format que le client : c'est le contrat client / serveur."""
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

class EncryptedAuditReportAPITests(AuditReportAPITests):
    """Rapports chiffres envoyes au vrai point d'acces."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        pem = cls.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        cls.key_override = override_settings(REPORT_PRIVATE_KEY_B64=_b64(pem))
        cls.key_override.enable()

    @classmethod
    def tearDownClass(cls):
        cls.key_override.disable()
        super().tearDownClass()

    def _encrypted_payload(self, device_id=None):
        sections = {
            "summary": self.payload["summary"],
            "findings": self.payload["findings"],
            "recommendations": self.payload["recommendations"],
        }
        return {
            "key": self.payload["key"],
            "device_id": self.payload["device_id"],
            "score": self.payload["score"],
            "encrypted": _envelope(
                self.private_key.public_key(),
                device_id or self.payload["device_id"],
                sections,
            ),
        }

    def test_encrypted_report_is_decrypted_and_saved(self):
        response = self.client.post(self.url, self._encrypted_payload(), format="json")

        self.assertEqual(response.status_code, 201)
        report = AuditReport.objects.get(device=self.device)
        self.assertEqual(report.summary, self.payload["summary"])
        self.assertEqual(report.findings, self.payload["findings"])
        self.assertEqual(report.recommendations, self.payload["recommendations"])

    def test_report_for_another_device_is_refused(self):
        payload = self._encrypted_payload(device_id="PC-AUTRE")

        response = self.client.post(self.url, payload, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertFalse(AuditReport.objects.exists())

    def test_tampered_report_is_refused(self):
        payload = self._encrypted_payload()
        raw = bytearray(base64.b64decode(payload["encrypted"]["encrypted_report"]))
        raw[0] ^= 1
        payload["encrypted"]["encrypted_report"] = _b64(bytes(raw))

        response = self.client.post(self.url, payload, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertFalse(AuditReport.objects.exists())

    def test_plaintext_still_accepted_during_transition(self):
        response = self.client.post(self.url, self.payload, format="json")

        self.assertEqual(response.status_code, 201)

    def test_plaintext_refused_when_encryption_is_required(self):
        with override_settings(REQUIRE_ENCRYPTED_REPORTS=True):
            response = self.client.post(self.url, self.payload, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertFalse(AuditReport.objects.exists())

    def test_encrypted_report_accepted_when_encryption_is_required(self):
        with override_settings(REQUIRE_ENCRYPTED_REPORTS=True):
            response = self.client.post(
                self.url, self._encrypted_payload(), format="json"
            )

        self.assertEqual(response.status_code, 201)