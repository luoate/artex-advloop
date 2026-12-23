from django.urls import include, path

from taskmanager import views

urlpatterns = [
    path("", views.index),
    path("health", views.health),
    path("health/", views.health),
    path("taskManager/", include("taskmanager.taskmanager_urls")),
]
