# Mise en ligne de SystAudit

## 1. Prérequis
- Un hébergeur qui exécute un Dockerfile et fournit PostgreSQL
- Un nom de domaine avec HTTPS
- Un compte SMTP pour l'envoi des e-mails

## 2. Variables d'environnement
Ne jamais les enregistrer dans Git. Voir aussi `saas/env.example`.

| Variable | Valeur en production |
|---|---|
| `DJANGO_SECRET_KEY` | longue valeur aléatoire |
| `DJANGO_DEBUG` | `False` |
| `DJANGO_ALLOWED_HOSTS` | `votre-domaine` |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | `https://votre-domaine` |
| `DJANGO_BEHIND_PROXY` | `true` si le HTTPS est géré par un proxy |
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_HOST`, `POSTGRES_PORT` | fournis par l'hébergeur |
| `DJANGO_EMAIL_BACKEND` | `django.core.mail.backends.smtp.EmailBackend` |
| `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`, `DEFAULT_FROM_EMAIL` | fournis par le service SMTP |
| `SYSAUDIT_CLIENT_DOWNLOAD_URL` | adresse HTTPS de l'exécutable du client |

## 3. Démarrage
Le conteneur applique les migrations puis lance Gunicorn sur le port `PORT` (8000 par défaut).

Créer l'administrateur : `python manage.py createsuperuser`

Contrôler la configuration : `python manage.py check --deploy`

Essai local avec `docker compose up --build` : mettre `DJANGO_DEBUG=True` dans `.env`,
sinon le site redirige vers HTTPS.

## 4. Après la mise en ligne
- Planifier les sauvegardes PostgreSQL et tester une restauration
- Planifier `python manage.py send_monthly_reminders` une fois par mois
- Tester FedaPay en `sandbox` avant de passer en `live`
  (webhook : `https://votre-domaine/billing/webhook/fedapay/`)
- Fabriquer le client Windows avec l'adresse du site

## 5. Sécurité derrière un proxy
`DJANGO_NUM_PROXIES` indique le nombre de proxys devant le site (1 par défaut avec
`DJANGO_BEHIND_PROXY=true`). Le vérifier chez l'hébergeur avant l'ouverture au public.
