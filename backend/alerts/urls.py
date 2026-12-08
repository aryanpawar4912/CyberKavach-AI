from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import AlertStatisticsView, SecurityAlertViewSet
from .timeline_views import AttackTimelineView

router = DefaultRouter()
router.register(r'', SecurityAlertViewSet)

urlpatterns = [
    path('statistics/', AlertStatisticsView.as_view(), name='alert-statistics'),
    path('timeline/', AttackTimelineView.as_view(), name='alert-timeline'),
    path('', include(router.urls)),
]
