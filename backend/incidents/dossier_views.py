import hashlib
import html
import json
import re
from django.http import HttpResponse
from django.utils import timezone
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsInvestigator
from alerts.models import SecurityAlert
from audit.models import AuditLog
from incidents.models import Incident
from network.models import BehavioralPortScanAlert

_ALERT_REF_RE = re.compile(r"(?:Alert\s*#|alert_id[:=]\s*)(\d+)", re.IGNORECASE)


def _extract_referenced_alert_ids(incident: Incident) -> list[int]:
    ids = set()
    for text in [incident.title or "", incident.description or ""]:
        for m in _ALERT_REF_RE.findall(text):
            ids.add(int(m))
    for note in incident.notes or []:
        if isinstance(note, dict):
            for m in _ALERT_REF_RE.findall(str(note.get("text", ""))):
                ids.add(int(m))
    return sorted(ids)


def build_incident_dossier(incident: Incident) -> dict:
    ref_alert_ids = _extract_referenced_alert_ids(incident)
    linked_alerts_qs = (
        SecurityAlert.objects.select_related("detection_record", "live_detection", "assigned_to")
        .filter(id__in=ref_alert_ids)
        .exclude(detection_record__dataset__is_demo=True)
    )

    source_ips = set()
    dest_ips = set()
    linked_ml_detections = []
    linked_alerts = []

    for a in linked_alerts_qs:
        if a.source_ip:
            source_ips.add(a.source_ip)
        dst = a.detection_record.destination_ip if a.detection_record else None
        if dst:
            dest_ips.add(dst)
        linked_alerts.append({
            "alert_id": a.id,
            "prediction": a.prediction,
            "severity": a.severity,
            "status": a.status,
            "source_ip": a.source_ip,
            "destination_ip": dst,
            "model_name": a.model_name,
            "created_at": a.created_at.isoformat(),
            "provenance": "security_alert",
        })
        if a.live_detection:
            ld = a.live_detection
            linked_ml_detections.append({
                "flow_uuid": str(ld.flow_uuid),
                "predicted_class": ld.predicted_class,
                "probability": ld.predicted_class_probability,
                "latency_ms": ld.latency_ms,
                "model_sha256": ld.model_sha256,
                "detected_at": ld.detected_at.isoformat(),
                "provenance": "ml_live_detection",
                "shap_available": False,
                "shap_note": "SHAP attributions are not stored on LiveDetection stream records.",
            })
        elif a.detection_record:
            dr = a.detection_record
            linked_ml_detections.append({
                "detection_record_id": dr.id,
                "predicted_class": dr.prediction,
                "probability": dr.confidence,
                "model_name": dr.model_name,
                "source_type": dr.source_type,
                "detected_at": dr.timestamp.isoformat(),
                "provenance": "batch_detection_record",
                "shap_available": bool(dr.features_json),
                "raw_features_present": bool(dr.features_json),
            })

    linked_behavioral = []
    if source_ips or dest_ips:
        beh_qs = BehavioralPortScanAlert.objects.filter(
            source_ip__in=list(source_ips | dest_ips)
        ).order_by("-detected_at")[:25]
        for b in beh_qs:
            linked_behavioral.append({
                "event_uuid": str(b.event_uuid),
                "source_ip": b.source_ip,
                "destination_ip": b.destination_ip,
                "distinct_port_count": b.distinct_port_count,
                "destination_ports": b.destination_ports,
                "threshold": b.threshold,
                "window_seconds": b.window_seconds,
                "detected_at": b.detected_at.isoformat(),
                "provenance": b.provenance,
            })

    audit_actions = [
        {
            "id": log.id,
            "actor": log.actor,
            "action": log.action,
            "outcome": log.outcome,
            "timestamp": log.timestamp.isoformat(),
            "provenance": "audit_log",
        }
        for log in AuditLog.objects.filter(object_id=f"INC-{incident.id}", is_demo=False).order_by("timestamp")
    ]

    dossier = {
        "project": "CyberKavach AI",
        "schema_version": "incident-dossier-v1",
        "generated_at": timezone.now().isoformat(),
        "incident": {
            "id": incident.id,
            "case_id": f"INC-{incident.id}",
            "title": incident.title,
            "description": incident.description or "",
            "status": incident.status,
            "severity": incident.severity,
            "assigned_to": incident.assigned_to or "Unassigned",
            "created_at": incident.created_at.isoformat(),
            "updated_at": incident.updated_at.isoformat(),
        },
        "observed_ips": {
            "source_ips": sorted(source_ips),
            "destination_ips": sorted(dest_ips),
        },
        "observed_evidence": {
            "linked_alerts": linked_alerts,
            "linked_ml_detections": linked_ml_detections,
            "linked_behavioral_alerts": linked_behavioral,
        },
        "analyst_interpretation": {
            "notes": incident.notes or [],
        },
        "investigation_actions": audit_actions,
    }
    canonical = json.dumps(dossier, sort_keys=True, separators=(",", ":")).encode("utf-8")
    dossier["dossier_sha256"] = hashlib.sha256(canonical).hexdigest()
    return dossier


def render_dossier_html(dossier: dict) -> str:
    e = html.escape
    inc = dossier["incident"]
    notes_html = "".join(
        f"<li><strong>@{e(str(n.get('author', 'analyst')))}</strong> ({e(str(n.get('at', '')))}): {e(str(n.get('text', '')))}</li>"
        for n in dossier["analyst_interpretation"]["notes"]
        if isinstance(n, dict)
    ) or "<li>No analyst notes recorded.</li>"

    alerts_html = "".join(
        f"<tr><td>#{e(str(a['alert_id']))}</td><td>{e(str(a['prediction']))}</td><td>{e(str(a['severity']))}</td><td>{e(str(a.get('source_ip') or '—'))}</td><td>{e(str(a['provenance']))}</td></tr>"
        for a in dossier["observed_evidence"]["linked_alerts"]
    ) or "<tr><td colspan='5'>No linked security alerts referenced on this incident.</td></tr>"

    beh_html = "".join(
        f"<tr><td>{e(str(b['source_ip']))} → {e(str(b['destination_ip']))}</td><td>{e(str(b['distinct_port_count']))}</td><td>{e(str(b['provenance']))}</td></tr>"
        for b in dossier["observed_evidence"]["linked_behavioral_alerts"]
    ) or "<tr><td colspan='3'>No linked behavioral PortScan alerts.</td></tr>"

    actions_html = "".join(
        f"<li>{e(str(act['timestamp']))} — <strong>{e(str(act['actor']))}</strong>: {e(str(act['action']))} ({e(str(act['outcome']))})</li>"
        for act in dossier["investigation_actions"]
    ) or "<li>No recorded audit actions.</li>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{e(inc['case_id'])} — CyberKavach AI Case Dossier</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; color: #111827; margin: 32px; line-height: 1.5; }}
    h1, h2 {{ border-bottom: 1px solid #d1d5db; padding-bottom: 4px; }}
    table {{ width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 13px; }}
    th, td {{ border: 1px solid #d1d5db; padding: 6px 8px; text-align: left; }}
    th {{ background: #f3f4f6; }}
    .meta {{ font-size: 13px; color: #374151; }}
    .sha {{ font-family: monospace; font-size: 12px; word-break: break-all; }}
  </style>
</head>
<body>
  <h1>{e(inc['case_id'])}: {e(inc['title'])}</h1>
  <p class="meta">
    <strong>Project:</strong> {e(dossier['project'])} |
    <strong>Generated:</strong> {e(dossier['generated_at'])} |
    <strong>Severity:</strong> {e(inc['severity'].upper())} |
    <strong>Status:</strong> {e(inc['status'].upper())} |
    <strong>Assigned:</strong> {e(inc['assigned_to'])}
  </p>
  <p><strong>Description:</strong> {e(inc['description'] or 'None provided.')}</p>
  <p class="sha"><strong>Dossier SHA-256:</strong> {e(dossier['dossier_sha256'])}</p>

  <h2>Observed Evidence — Linked Security Alerts</h2>
  <table><thead><tr><th>ID</th><th>Prediction</th><th>Severity</th><th>Source IP</th><th>Provenance</th></tr></thead><tbody>{alerts_html}</tbody></table>

  <h2>Observed Evidence — Behavioral PortScan Alerts</h2>
  <table><thead><tr><th>Pair</th><th>Distinct Ports</th><th>Provenance</th></tr></thead><tbody>{beh_html}</tbody></table>

  <h2>Analyst Interpretation &amp; Notes</h2>
  <ul>{notes_html}</ul>

  <h2>Investigation Audit Trail</h2>
  <ul>{actions_html}</ul>
</body>
</html>"""


class IncidentDossierView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request, pk):
        try:
            incident = Incident.objects.get(pk=pk, is_demo=False)
        except Incident.DoesNotExist:
            return Response({"error": "Incident not found."}, status=status.HTTP_404_NOT_FOUND)

        export_format = (request.query_params.get("export_format") or "json").strip().lower()
        if export_format not in ("json", "html"):
            return Response({"error": "Unsupported export_format. Use 'json' or 'html'."}, status=status.HTTP_400_BAD_REQUEST)

        dossier = build_incident_dossier(incident)
        AuditLog.objects.create(
            actor=request.user.username if request.user.is_authenticated else "system",
            action=f"Exported case dossier for INC-{incident.id} ({export_format})",
            object_id=f"INC-{incident.id}",
            outcome="success",
            is_demo=False,
            ip_address=request.META.get("REMOTE_ADDR"),
        )

        if export_format == "html":
            resp = HttpResponse(render_dossier_html(dossier), content_type="text/html; charset=utf-8")
            resp["Content-Disposition"] = f'attachment; filename="INC-{incident.id}_dossier.html"'
            return resp

        resp = HttpResponse(json.dumps(dossier, indent=2), content_type="application/json; charset=utf-8")
        resp["Content-Disposition"] = f'attachment; filename="INC-{incident.id}_dossier.json"'
        return resp
