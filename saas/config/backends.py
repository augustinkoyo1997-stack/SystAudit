from axes.backends import AxesStandaloneBackend


class LoginLockBackend(AxesStandaloneBackend):
    """Applique le blocage aux requêtes web ; ignore les appels sans requête."""

    def authenticate(self, request, username=None, password=None, **kwargs):
        if request is None:
            return None
        return super().authenticate(request, username, password, **kwargs)
