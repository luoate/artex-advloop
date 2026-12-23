from django.urls import path

from taskmanager import views

urlpatterns = [
    path("", views.index),
    path("login/", views.login, name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path("search/", views.search, name="search"),
]
