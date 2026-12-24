# 1. Image Python de base
FROM python:3.12-slim

# 2. Définir le répertoire de travail
WORKDIR /app

# 3. Désactiver les fichiers Python .pyc
ENV PYTHONDONTWRITEBYTECODE=1

# 4. Afficher directement les logs Python
ENV PYTHONUNBUFFERED=1
# Le code de src/ (racine du dépôt) est importé par le site
ENV PYTHONPATH=/app

# 5. Installer les dépendances Python
COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

# 6. Copier le code source du projet
COPY . .

# 7. Définir le répertoire Django
WORKDIR /app/saas

# 8. Rassembler les fichiers statiques (clé factice, utilisée au build seulement)
RUN DJANGO_SECRET_KEY=build-only-key python manage.py collectstatic --noinput

# 9. Ne pas exécuter l'application en root
RUN useradd --create-home sysaudit
USER sysaudit

# 10. Exposer le port
EXPOSE 8000

# 11. Appliquer les migrations puis démarrer Gunicorn
CMD ["sh", "-c", "python manage.py migrate --noinput && exec gunicorn config.wsgi:application --bind 0.0.0.0:${PORT:-8000} --workers ${WEB_CONCURRENCY:-2} --access-logfile -"]
