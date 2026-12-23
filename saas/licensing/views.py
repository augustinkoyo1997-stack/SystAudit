import json

from django.core.exceptions import ValidationError
from rest_framework.decorators import api_view
from rest_framework.response import Response
from django.db import transaction

from accounts.models import License, ManagedComputer, Workspace, WorkspaceActivity
from .alerts import notify_audit_alerts
from .models import AuditReport, LicensedDevice
from .report_crypto import (
    ReportDecryptionError,
    decrypt_report_sections,
    encrypted_reports_required,
)


MAX_FINDINGS = 500
MAX_RECOMMENDATIONS = 200
MAX_REPORT_BYTES = 512 * 1024


def _get_license_error(license_obj):
    """Retourne le motif d'invalidité de la licence, ou None si elle est valide."""
    if license_obj.is_valid:
        return None

    if not license_obj.is_active:
        return "License is inactive."

    return "License expired."


@api_view(["POST"])
def validate_license(request):
    key = request.data.get("key")

    if not key:
        return Response(
            {
                "valid": False,
                "error": "License key is required.",
            },
            status=400,
        )

    try:
        license_obj = License.objects.select_related("user").get(key=key)
    except License.DoesNotExist:
        return Response(
            {
                "valid": False,
                "error": "Invalid license.",
            },
            status=404,
        )
    except (ValidationError, ValueError):
        return Response(
            {
                "valid": False,
                "error": "Invalid license format.",
            },
            status=400,
        )

    license_error = _get_license_error(license_obj)

    if license_error:
        return Response(
            {
                "valid": False,
                "error": license_error,
            },
            status=403,
        )

    return Response(
        {
            "valid": True,
            "license": str(license_obj.key),
            "plan": license_obj.plan,
            "max_devices": license_obj.max_devices,
            "expires_at": license_obj.expires_at,
        }
    )


@api_view(["POST"])
@transaction.atomic
def activate_device(request):
    key = request.data.get("key")
    device_id = request.data.get("device_id")

    if not key:
        return Response(
            {
                "activated": False,
                "error": "License key is required.",
            },
            status=400,
        )

    if not device_id:
        return Response(
            {
                "activated": False,
                "error": "Device ID is required.",
            },
            status=400,
        )

    try:
        license_obj = License.objects.select_for_update().get(key=key)
    except License.DoesNotExist:
        return Response(
            {
                "activated": False,
                "error": "Invalid license.",
            },
            status=404,
        )
    except (ValidationError, ValueError):
        return Response(
            {
                "activated": False,
                "error": "Invalid license format.",
            },
            status=400,
        )

    license_error = _get_license_error(license_obj)

    if license_error:
        return Response(
            {
                "activated": False,
                "error": license_error,
            },
            status=403,
        )

    existing_device = LicensedDevice.objects.filter(
        license=license_obj,
        device_id=device_id,
    ).first()

    if existing_device:
        existing_device.save(update_fields=["last_seen_at"])

        return Response(
            {
                "activated": True,
                "message": "Device already activated.",
                "device_id": device_id,
                "devices_used": license_obj.devices.count(),
                "max_devices": license_obj.max_devices,
            }
        )

    devices_used = license_obj.devices.count()

    if devices_used >= license_obj.max_devices:
        return Response(
            {
                "activated": False,
                "error": "Maximum number of devices reached.",
                "devices_used": devices_used,
                "max_devices": license_obj.max_devices,
            },
            status=409,
        )

    device = LicensedDevice.objects.create(
        license=license_obj,
        device_id=device_id,
    )

    return Response(
        {
            "activated": True,
            "message": "Device activated successfully.",
            "device_id": device.device_id,
            "devices_used": license_obj.devices.count(),
            "max_devices": license_obj.max_devices,
        },
        status=201,
    )


@api_view(["POST"])
def submit_audit_report(request):
    key = request.data.get("key")
    device_id = request.data.get("device_id")
    score = request.data.get("score")
    summary = request.data.get("summary")
    findings = request.data.get("findings")
    recommendations = request.data.get("recommendations")

    if not key:
        return Response(
            {
                "saved": False,
                "error": "License key is required.",
            },
            status=400,
        )

    if not device_id:
        return Response(
            {
                "saved": False,
                "error": "Device ID is required.",
            },
            status=400,
        )

    if score is None:
        return Response(
            {
                "saved": False,
                "error": "Score is required.",
            },
            status=400,
        )

    try:
        score = int(score)
    except (TypeError, ValueError):
        return Response(
            {
                "saved": False,
                "error": "Score must be an integer.",
            },
            status=400,
        )

    if not 0 <= score <= 100:
        return Response(
            {
                "saved": False,
                "error": "Score must be between 0 and 100.",
            },
            status=400,
        )

    encrypted_envelope = request.data.get("encrypted")

    if encrypted_envelope is not None:
        try:
            sections = decrypt_report_sections(encrypted_envelope, device_id)
        except ReportDecryptionError:
            return Response(
                {
                    "saved": False,
                    "error": "Encrypted report could not be decrypted.",
                },
                status=400,
            )

        summary = sections.get("summary")
        findings = sections.get("findings")
        recommendations = sections.get("recommendations")
    elif encrypted_reports_required():
        return Response(
            {
                "saved": False,
                "error": "Encrypted reports are required.",
            },
            status=400,
        )

    if summary is None:
        summary = {}

    if findings is None:
        findings = []

    if recommendations is None:
        recommendations = []

    if not isinstance(summary, dict):
        return Response(
            {
                "saved": False,
                "error": "Summary must be an object.",
            },
            status=400,
        )

    if not isinstance(findings, list):
        return Response(
            {
                "saved": False,
                "error": "Findings must be a list.",
            },
            status=400,
        )

    if not isinstance(recommendations, list):
        return Response(
            {
                "saved": False,
                "error": "Recommendations must be a list.",
            },
            status=400,
        )

    if (
        len(findings) > MAX_FINDINGS
        or len(recommendations) > MAX_RECOMMENDATIONS
        or len(json.dumps([summary, findings, recommendations]))
        > MAX_REPORT_BYTES
    ):
        return Response(
            {
                "saved": False,
                "error": "Audit report is too large.",
            },
            status=413,
        )

    try:
        license_obj = License.objects.get(key=key)
    except License.DoesNotExist:
        return Response(
            {
                "saved": False,
                "error": "Invalid license.",
            },
            status=404,
        )
    except (ValidationError, ValueError):
        return Response(
            {
                "saved": False,
                "error": "Invalid license format.",
            },
            status=400,
        )

    license_error = _get_license_error(license_obj)

    if license_error:
        return Response(
            {
                "saved": False,
                "error": license_error,
            },
            status=403,
        )

    try:
        device = LicensedDevice.objects.get(
            license=license_obj,
            device_id=device_id,
        )
    except LicensedDevice.DoesNotExist:
        return Response(
            {
                "saved": False,
                "error": "Device is not authorized for this license.",
            },
            status=403,
        )

    device.save(update_fields=["last_seen_at"])

    report = AuditReport.objects.create(
        device=device,
        score=score,
        summary=summary,
        findings=findings,
        recommendations=recommendations,
    )
    notify_audit_alerts(report)
    workspace = Workspace.objects.filter(license=device.license).first()
    if workspace:
        managed_computer = ManagedComputer.objects.filter(licensed_device=device).first()
        target_label = managed_computer.asset_tag if managed_computer else f"Appareil ••••{device.device_id[-4:]}"
        WorkspaceActivity.objects.create(
            workspace=workspace,
            actor=None,
            action=WorkspaceActivity.ACTION_AUDIT_RECEIVED,
            target_label=target_label,
        )

    return Response(
        {
            "saved": True,
            "message": "Audit report saved successfully.",
            "report_id": report.id,
            "device_id": device.device_id,
            "score": report.score,
            "created_at": report.created_at,
        },
        status=201,
    )