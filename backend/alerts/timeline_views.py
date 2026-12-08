from datetime import datetime
from django.utils.dateparse import parse_date, parse_datetime
from django.utils import timezone
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsInvestigator
from alerts.models import SecurityAlert
from detection.models import LiveDetection
from incidents.models import Incident
from network.models import BehavioralPortScanAlert


def _parse_bound(raw: str, end_of_day: bool = False):
    if not raw:
        return None
    dt = parse_datetime(raw)
    if dt is not None:
        if timezone.is_naive(dt):
            return timezone.make_aware(dt, timezone.get_current_timezone())
        return dt
    d = parse_date(raw)
    if d is not None:
        t = datetime.max.time() if end_of_day else datetime.min.time()
        return timezone.make_aware(datetime.combine(d, t), timezone.get_current_timezone())
    return None


class AttackTimelineView(APIView):
    """
    Unified Chronological Security-Event Timeline (Phase 6).
    Correlates SecurityAlert, BehavioralPortScanAlert, LiveDetection, and Incident records
    strictly using real IP/foreign-key provenance without fabricating associations.
    """

    permission_classes = [IsInvestigator]

    def get(self, request):
        source_ip = (request.query_params.get("source_ip") or "").strip()
        destination_ip = (request.query_params.get("destination_ip") or "").strip()
        category = (request.query_params.get("category") or "").strip()
        severity = (request.query_params.get("severity") or "").strip().lower()
        provenance = (request.query_params.get("provenance") or "").strip().lower()
        start_dt = _parse_bound(request.query_params.get("start_date", ""), end_of_day=False)
        end_dt = _parse_bound(request.query_params.get("end_date", ""), end_of_day=True)

        try:
            page = max(1, int(request.query_params.get("page", 1)))
        except (TypeError, ValueError):
            page = 1
        try:
            page_size = min(50, max(1, int(request.query_params.get("page_size", 20))))
        except (TypeError, ValueError):
            page_size = 20

        ip_filter_active = bool(source_ip or destination_ip)
        correlated_events = []
        uncorrelated_events = []

        # 1. Behavioral PortScan Heuristic Alerts (have real source_ip & destination_ip)
        if not provenance or provenance == "behavioral_portscan_heuristic":
            beh_qs = BehavioralPortScanAlert.objects.all().order_by("-detected_at")
            if source_ip:
                beh_qs = beh_qs.filter(source_ip__icontains=source_ip)
            if destination_ip:
                beh_qs = beh_qs.filter(destination_ip__icontains=destination_ip)
            if category:
                beh_qs = beh_qs.filter(category__icontains=category)
            if start_dt:
                beh_qs = beh_qs.filter(detected_at__gte=start_dt)
            if end_dt:
                beh_qs = beh_qs.filter(detected_at__lte=end_dt)
            if severity and severity not in ("high", "warning"):
                beh_qs = beh_qs.none()

            for b in beh_qs[:200]:
                correlated_events.append({
                    "event_id": f"beh-{b.event_uuid}",
                    "timestamp": b.detected_at.isoformat(),
                    "source_ip": b.source_ip,
                    "destination_ip": b.destination_ip,
                    "event_category": b.category,
                    "provenance": "behavioral_portscan_heuristic",
                    "detection_source": "Behavioral TCP SYN Heuristic",
                    "severity": None,  # Behavioral heuristic does not fabricate ML severity
                    "ml_predicted_class": None,
                    "ml_probability": None,
                    "behavioral_distinct_ports": b.distinct_port_count,
                    "behavioral_threshold": b.threshold,
                    "behavioral_window_seconds": b.window_seconds,
                    "related_alert_id": None,
                    "related_incident_id": None,
                    "correlated_by_ip": True,
                })

        # 2. SecurityAlerts (have source_ip and optional detection_record.destination_ip)
        if not provenance or provenance == "security_alert":
            al_qs = (
                SecurityAlert.objects.select_related("detection_record", "live_detection", "assigned_to")
                .exclude(detection_record__dataset__is_demo=True)
                .order_by("-created_at")
            )
            if source_ip:
                al_qs = al_qs.filter(source_ip__icontains=source_ip)
            if destination_ip:
                al_qs = al_qs.filter(detection_record__destination_ip__icontains=destination_ip)
            if category:
                al_qs = al_qs.filter(prediction__icontains=category)
            if severity:
                al_qs = al_qs.filter(severity=severity)
            if start_dt:
                al_qs = al_qs.filter(created_at__gte=start_dt)
            if end_dt:
                al_qs = al_qs.filter(created_at__lte=end_dt)

            for a in al_qs[:200]:
                dst_ip = a.detection_record.destination_ip if a.detection_record else None
                has_ip = bool(a.source_ip or dst_ip)
                ml_prob = (
                    a.live_detection.predicted_class_probability
                    if a.live_detection
                    else (a.detection_record.confidence if a.detection_record else None)
                )
                entry = {
                    "event_id": f"alert-{a.id}",
                    "timestamp": a.created_at.isoformat(),
                    "source_ip": a.source_ip,
                    "destination_ip": dst_ip,
                    "event_category": a.prediction,
                    "provenance": "security_alert",
                    "detection_source": f"SecurityAlert ({a.model_name})",
                    "severity": a.severity,
                    "ml_predicted_class": a.prediction if (a.live_detection or a.detection_record) else None,
                    "ml_probability": ml_prob,
                    "behavioral_distinct_ports": None,
                    "behavioral_threshold": None,
                    "related_alert_id": a.id,
                    "related_incident_id": None,
                    "correlated_by_ip": has_ip,
                    "status": a.status,
                }
                if has_ip:
                    correlated_events.append(entry)
                elif not ip_filter_active:
                    uncorrelated_events.append(entry)

        # 3. LiveDetection records (unlinked to SecurityAlert lack IP fields -> uncorrelated unless IP filter inactive)
        if (not provenance or provenance == "ml_live_detection") and not ip_filter_active:
            ld_qs = LiveDetection.objects.select_related("alert").order_by("-detected_at")
            if category:
                ld_qs = ld_qs.filter(predicted_class__icontains=category)
            if start_dt:
                ld_qs = ld_qs.filter(detected_at__gte=start_dt)
            if end_dt:
                ld_qs = ld_qs.filter(detected_at__lte=end_dt)
            if not severity:
                for ld in ld_qs[:100]:
                    linked_alert = getattr(ld, "alert", None)
                    uncorrelated_events.append({
                        "event_id": f"live-{ld.flow_uuid}",
                        "timestamp": ld.detected_at.isoformat(),
                        "source_ip": linked_alert.source_ip if linked_alert else None,
                        "destination_ip": None,
                        "event_category": ld.predicted_class,
                        "provenance": "ml_live_detection",
                        "detection_source": "Supervised ML (Pinned RF v2)",
                        "severity": linked_alert.severity if linked_alert else None,
                        "ml_predicted_class": ld.predicted_class,
                        "ml_probability": ld.predicted_class_probability,
                        "latency_ms": ld.latency_ms,
                        "behavioral_distinct_ports": None,
                        "behavioral_threshold": None,
                        "related_alert_id": linked_alert.id if linked_alert else None,
                        "related_incident_id": None,
                        "correlated_by_ip": False,
                    })

        # 4. Incidents (lack IP fields -> uncorrelated)
        if (not provenance or provenance == "incident") and not ip_filter_active:
            inc_qs = Incident.objects.filter(is_demo=False).order_by("-created_at")
            if severity:
                inc_qs = inc_qs.filter(severity=severity)
            if category:
                inc_qs = inc_qs.filter(title__icontains=category)
            if start_dt:
                inc_qs = inc_qs.filter(created_at__gte=start_dt)
            if end_dt:
                inc_qs = inc_qs.filter(created_at__lte=end_dt)
            for inc in inc_qs[:100]:
                uncorrelated_events.append({
                    "event_id": f"inc-{inc.id}",
                    "timestamp": inc.created_at.isoformat(),
                    "source_ip": None,
                    "destination_ip": None,
                    "event_category": f"INC-{inc.id}: {inc.title}",
                    "provenance": "incident",
                    "detection_source": "Analyst Incident Record",
                    "severity": inc.severity,
                    "ml_predicted_class": None,
                    "ml_probability": None,
                    "behavioral_distinct_ports": None,
                    "behavioral_threshold": None,
                    "related_alert_id": None,
                    "related_incident_id": inc.id,
                    "correlated_by_ip": False,
                    "status": inc.status,
                })

        correlated_events.sort(key=lambda x: x["timestamp"], reverse=True)
        uncorrelated_events.sort(key=lambda x: x["timestamp"], reverse=True)

        total = len(correlated_events)
        total_pages = max(1, (total + page_size - 1) // page_size)
        start_idx = (page - 1) * page_size
        paged_events = correlated_events[start_idx : start_idx + page_size]

        return Response({
            "count": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "events": paged_events,
            "uncorrelated_count": len(uncorrelated_events),
            "uncorrelated_events": uncorrelated_events[:25],
        })
