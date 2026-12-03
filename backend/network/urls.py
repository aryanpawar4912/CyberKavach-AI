from django.urls import path
from .views import NetworkTopologyView, NodeDetailView
from .views_monitor import (
    MonitorStatusView,
    MonitorStartView,
    MonitorStopView,
    MonitorInterfacesView,
    MonitorFlowsView,
    QueueObservabilityView,
)

urlpatterns = [
    path('topology/', NetworkTopologyView.as_view(), name='network-topology'),
    path('nodes/<str:node_id>/', NodeDetailView.as_view(), name='network-node-detail'),
    path('monitor/status/', MonitorStatusView.as_view(), name='monitor-status'),
    path('monitor/start/', MonitorStartView.as_view(), name='monitor-start'),
    path('monitor/stop/', MonitorStopView.as_view(), name='monitor-stop'),
    path('monitor/interfaces/', MonitorInterfacesView.as_view(), name='monitor-interfaces'),
    path('monitor/flows/', MonitorFlowsView.as_view(), name='monitor-flows'),
    path('monitor/queue-metrics/', QueueObservabilityView.as_view(), name='monitor-queue-metrics'),
]
