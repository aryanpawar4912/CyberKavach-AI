from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import IncidentViewSet
from .dossier_views import IncidentDossierView

router = DefaultRouter()
router.register(r'', IncidentViewSet)

urlpatterns = [
    path('<int:pk>/dossier/', IncidentDossierView.as_view(), name='incident-dossier'),
    path('', include(router.urls)),
]
