from django.conf import settings


class ClientIPMiddleware:
    """Retrouve l'adresse du visiteur derrière des proxys de confiance.

    Seules les entrées ajoutées par nos proxys (les dernières de
    X-Forwarded-For) sont fiables : le début est choisi par le visiteur.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        count = settings.NUM_PROXIES
        chain = [
            part.strip()
            for part in request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")
            if part.strip()
        ]
        if count > 0 and len(chain) >= count:
            request.META["REMOTE_ADDR"] = chain[-count]
        return self.get_response(request)
