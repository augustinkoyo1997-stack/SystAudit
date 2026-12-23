import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from src.report_encryption import (
    decrypt_report,
    encrypt_report,
    encrypt_sections,
    from_envelope,
    report_aad,
)

SECTIONS = {
    "summary": {"high": 1, "medium": 0, "low": 2},
    "findings": [{"id": "firewall", "title": "Pare-feu d\u00e9sactiv\u00e9"}],
    "recommendations": ["Activer le pare-feu"],
}


@pytest.fixture(scope="module")
def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _public_pem(private_key):
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def test_encrypt_report_roundtrip(private_key):
    report = b"rapport de test"

    result = encrypt_report(report, private_key.public_key())

    assert decrypt_report(result, private_key) == report
    assert result["encrypted_report"] != report


def test_report_is_bound_to_the_device(private_key):
    result = encrypt_report(
        b"secret", private_key.public_key(), aad=report_aad("dev-1")
    )

    assert decrypt_report(result, private_key, aad=report_aad("dev-1")) == b"secret"
    with pytest.raises(InvalidTag):
        decrypt_report(result, private_key, aad=report_aad("dev-2"))


def test_tampered_ciphertext_is_rejected(private_key):
    result = encrypt_report(b"secret", private_key.public_key())
    tampered = bytearray(result["encrypted_report"])
    tampered[0] ^= 1
    result["encrypted_report"] = bytes(tampered)

    with pytest.raises(InvalidTag):
        decrypt_report(result, private_key)


def test_envelope_survives_json(private_key):
    envelope = encrypt_sections(SECTIONS, _public_pem(private_key), "dev-1")
    envelope = json.loads(json.dumps(envelope))

    plaintext = decrypt_report(
        from_envelope(envelope), private_key, aad=report_aad("dev-1")
    )

    assert json.loads(plaintext) == SECTIONS


def test_server_code_reads_the_client_envelope(private_key):
    pytest.importorskip("django")
    path = Path(__file__).resolve().parents[1] / "saas" / "licensing" / "report_crypto.py"
    spec = importlib.util.spec_from_file_location("server_report_crypto", path)
    server = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server)

    envelope = encrypt_sections(SECTIONS, _public_pem(private_key), "dev-1")
    envelope = json.loads(json.dumps(envelope))

    assert (
        server.decrypt_report_sections(envelope, "dev-1", private_key=private_key)
        == SECTIONS
    )
    with pytest.raises(server.ReportDecryptionError):
        server.decrypt_report_sections(envelope, "dev-2", private_key=private_key)