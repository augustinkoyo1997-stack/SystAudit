import base64
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_KEY_SIZE = 256  # bits
NONCE_SIZE = 12     # octets, taille recommandee pour GCM
ENVELOPE_VERSION = 1
AAD_PREFIX = b"sysaudit-report-v1:"
_ENVELOPE_FIELDS = ("encrypted_key", "nonce", "encrypted_report")


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def report_aad(device_id) -> bytes:
    """Lie le rapport chiffre a l'appareil : un bloc copie ailleurs est refuse."""
    return AAD_PREFIX + str(device_id).encode("utf-8")


def encrypt_report(report: bytes, public_key, aad=None) -> dict:
    """Chiffre un rapport avec AES-256-GCM et protege la cle AES avec RSA-OAEP."""
    aes_key = AESGCM.generate_key(bit_length=AES_KEY_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    encrypted_report = AESGCM(aes_key).encrypt(nonce, report, aad)
    encrypted_key = public_key.encrypt(aes_key, _oaep())

    return {
        "encrypted_key": encrypted_key,
        "nonce": nonce,
        "encrypted_report": encrypted_report,
    }


def decrypt_report(encrypted: dict, private_key, aad=None) -> bytes:
    """Operation inverse de encrypt_report (cle privee requise)."""
    aes_key = private_key.decrypt(encrypted["encrypted_key"], _oaep())
    return AESGCM(aes_key).decrypt(
        encrypted["nonce"], encrypted["encrypted_report"], aad
    )


def to_envelope(encrypted: dict) -> dict:
    """Met le resultat de encrypt_report sous une forme compatible JSON."""
    envelope = {"v": ENVELOPE_VERSION}
    for field in _ENVELOPE_FIELDS:
        envelope[field] = base64.b64encode(encrypted[field]).decode("ascii")
    return envelope


def from_envelope(envelope: dict) -> dict:
    return {
        field: base64.b64decode(envelope[field], validate=True)
        for field in _ENVELOPE_FIELDS
    }


def load_public_key(pem):
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    return serialization.load_pem_public_key(pem)


def encrypt_sections(sections: dict, public_key_pem, device_id) -> dict:
    """Chiffre summary/findings/recommendations et renvoie l'enveloppe JSON."""
    data = json.dumps(
        sections, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    encrypted = encrypt_report(
        data, load_public_key(public_key_pem), aad=report_aad(device_id)
    )
    return to_envelope(encrypted)