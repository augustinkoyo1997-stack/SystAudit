# 1. Image Python de base
FROM python:3.12-slim

# 2. Définir le répertoire de travail
WORKDIR /app

# 3. Désactiver les fichiers Python .pyc
ENV PYTHONDONTWRITEBYTECODE=1

# 4. Afficher directement les logs Python
ENV PYTHONUNBUFFERED=1

# 5. Installer les dépendances Python
COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

# 6. Copier le code source du projet
COPY . .

# 7. Définir le répertoire Django
WORKDIR /app/saas

# 8. Exposer le port Django
EXPOSE 8000

# 9. Démarrer le serveur Django
CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]