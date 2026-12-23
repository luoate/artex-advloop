from django.apps import AppConfig


class TaskManagerConfig(AppConfig):
    name = "taskmanager"
    label = "taskmanager"

    def ready(self):
        from taskmanager.gt import install

        install()
