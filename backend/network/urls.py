from django.urls import path
from .views import NetworkTopologyView, NodeDetailView
from .views_monitor import (
    MonitorStatusView,
    MonitorStartView,
    MonitorStopView,
    MonitorInterfacesView,
    MonitorFlowsView,
    QueueObservabilityView,
    BehavioralPortScanAlertListView,
)
from .views_devices import (
    DeviceInterfacesView,
    DeviceDiscoverView,
    DeviceStatusView,
)
from .pcap_replay_views import (
    PcapReplaySessionListView,
    PcapReplayUploadView,
    PcapReplayDetailView,
    PcapReplayControlView,
)
from .sensor_ingest_views import SensorIngestView

urlpatterns = [
    path('topology/', NetworkTopologyView.as_view(), name='network-topology'),
    path('nodes/<str:node_id>/', NodeDetailView.as_view(), name='network-node-detail'),
    path('monitor/status/', MonitorStatusView.as_view(), name='monitor-status'),
    path('monitor/start/', MonitorStartView.as_view(), name='monitor-start'),
    path('monitor/stop/', MonitorStopView.as_view(), name='monitor-stop'),
    path('monitor/interfaces/', MonitorInterfacesView.as_view(), name='monitor-interfaces'),
    path('monitor/flows/', MonitorFlowsView.as_view(), name='monitor-flows'),
    path('monitor/queue-metrics/', QueueObservabilityView.as_view(), name='monitor-queue-metrics'),
    path('behavioral-alerts/', BehavioralPortScanAlertListView.as_view(), name='network-behavioral-alerts'),
    path('devices/interfaces/', DeviceInterfacesView.as_view(), name='network-device-interfaces'),
    path('devices/discover/', DeviceDiscoverView.as_view(), name='network-device-discover'),
    path('devices/status/', DeviceStatusView.as_view(), name='network-device-status'),
    path('pcap-replay/sessions/', PcapReplaySessionListView.as_view(), name='pcap-replay-list'),
    path('pcap-replay/upload/', PcapReplayUploadView.as_view(), name='pcap-replay-upload'),
    path('pcap-replay/sessions/<uuid:session_id>/', PcapReplayDetailView.as_view(), name='pcap-replay-detail'),
    path('pcap-replay/sessions/<uuid:session_id>/start/', PcapReplayControlView.as_view(action_type='start'), name='pcap-replay-start'),
    path('pcap-replay/sessions/<uuid:session_id>/pause/', PcapReplayControlView.as_view(action_type='pause'), name='pcap-replay-pause'),
    path('pcap-replay/sessions/<uuid:session_id>/resume/', PcapReplayControlView.as_view(action_type='resume'), name='pcap-replay-resume'),
    path('pcap-replay/sessions/<uuid:session_id>/stop/', PcapReplayControlView.as_view(action_type='stop'), name='pcap-replay-stop'),
    path('sensor/ingest/', SensorIngestView.as_view(), name='network-sensor-ingest'),
]
