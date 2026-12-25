from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings


class SecurityTests(TestCase):
    def setUp(self):
        cache.clear()
        get_user_model().objects.create_user(
            "a@example.com", password="Motdepasse!12345"
        )

    def _login(self, password):
        return self.client.post(
            "/accounts/login/",
            {"username": "a@example.com", "password": password},
        )

    def test_login_locked_after_repeated_failures(self):
        for _ in range(5):
            self._login("faux")
        self.assertEqual(self._login("Motdepasse!12345").status_code, 429)

    @override_settings(NUM_PROXIES=1)
    def test_forged_forwarded_for_does_not_bypass_throttle(self):
        codes = [
            self.client.post(
                "/api/license/validate/",
                {"key": "x"},
                HTTP_X_FORWARDED_FOR=f"2.2.{i}.1, 9.9.9.9",
            ).status_code
            for i in range(65)
        ]
        self.assertIn(429, codes)
