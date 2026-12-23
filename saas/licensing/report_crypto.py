import base64
import binascii
import json

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings

ENVELOPE_VERSION = 1
NONCE_SIZE = 12
AAD_PREFIX = b"sysaudit-report-v1:"


class ReportDecryptionError(Exception):
    """Rapport chiffre illisible, falsifie ou mal forme."""


def encrypted_reports_required():
    return bool(getattr(settings, "REQUIRE_ENCRYPTED_REPORTS", False))


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _server_private_key():
    encoded = getattr(settings, "REPORT_PRIVATE_KEY_B64", "")

    if not encoded:
        raise ReportDecryptionError("Server private key is not configured.")

    try:
        return serialization.load_pem_private_key(
            base64.b64decode(encoded), password=None
        )
    except (ValueError, TypeError, binascii.Error, UnsupportedAlgorithm) as exc:
        raise ReportDecryptionError("Server private key is invalid.") from exc


def decrypt_report_sections(envelope, device_id, private_key=None):
    """Dechiffre l'enveloppe envoyee par le client et renvoie un dictionnaire."""
    if not isinstance(envelope, dict) or envelope.get("v") != ENVELOPE_VERSION:
        raise ReportDecryptionError("Unsupported encrypted report format.")

    try:
        encrypted_key = base64.b64decode(envelope["encrypted_key"], validate=True)
        nonce = base64.b64decode(envelope["nonce"], validate=True)
        ciphertext = base64.b64decode(envelope["encrypted_report"], validate=True)
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise ReportDecryptionError("Malformed encrypted report.") from exc

    if len(nonce) != NONCE_SIZE:
        raise ReportDecryptionError("Malformed encrypted report.")

    if private_key is None:
        private_key = _server_private_key()

    try:
        aes_key = private_key.decrypt(encrypted_key, _oaep())
        plaintext = AESGCM(aes_key).decrypt(
            nonce, ciphertext, AAD_PREFIX + str(device_id).encode("utf-8")
        )
        sections = json.loads(plaintext.decode("utf-8"))
    except (ValueError, InvalidTag) as exc:
        raise ReportDecryptionError("Encrypted report could not be decrypted.") from exc

    if not isinstance(sections, dict):
        raise ReportDecryptionError("Encrypted report content is invalid.")

    return sections