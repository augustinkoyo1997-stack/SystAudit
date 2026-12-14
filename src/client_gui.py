"""Client SystAudit a double-clic : une petite fenetre pour lancer un audit."""
import json
import multiprocessing
import os
import queue
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

APP_NAME = "SystAudit"
# A remplacer par l'adresse HTTPS du serveur avant de diffuser l'executable.
DEFAULT_SERVER_URL = "http://127.0.0.1:8000"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def config_dir():
    base = os.environ.get("APPDATA") or str(Path.home())
    path = Path(base) / APP_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def load_config():
    try:
        with open(config_dir() / "config.json", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_config(config):
    (config_dir() / "config.json").write_text(
        json.dumps(config, indent=2), encoding="utf-8"
    )


def resolve_server_url(config):
    value = os.environ.get("SYSAUDIT_API_URL") or config.get("server_url") or DEFAULT_SERVER_URL
    return value.strip().rstrip("/")


def validate_server_url(url):
    """HTTPS obligatoire, sauf pour localhost (meme regle que le client)."""
    parsed = urlparse(url)
    if parsed.scheme == "https" and parsed.hostname:
        return True
    return parsed.scheme == "http" and (parsed.hostname or "") in LOCAL_HOSTS


def _audit_worker(connection):
    """Execute dans un processus separe : l'audit ne peut pas figer la fenetre."""
    try:
        from src.audit_engine import run_audit

        connection.send(("ok", run_audit()))
    except Exception as exc:
        connection.send(("error", str(exc)))
    finally:
        connection.close()


def run_audit_isolated():
    """Lance l'audit dans un processus a part et renvoie le rapport."""
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(target=_audit_worker, args=(sender,), daemon=True)
    process.start()
    sender.close()
    try:
        status, payload = receiver.recv()
    except EOFError:
        raise RuntimeError("Le processus d'audit s'est arrêté de façon inattendue.")
    finally:
        process.join(timeout=5)
    if status != "ok":
        raise RuntimeError(payload)
    return payload


def run_client_audit(license_key, server_url, progress=lambda message: None):
    """Licence, audit, rapport local, envoi. Renvoie toujours un dict {ok, message}."""
    license_key = (license_key or "").strip()
    if not license_key:
        return {"ok": False, "message": "Saisissez votre clé de licence."}
    if not validate_server_url(server_url):
        return {
            "ok": False,
            "message": "L'adresse du serveur doit utiliser HTTPS (HTTP n'est accepté qu'en local).",
        }

    # Le client lit l'adresse du serveur a l'import : on la fixe avant.
    os.environ["SYSAUDIT_API_URL"] = server_url
    try:
        from src.license_client import submit_audit_report
        from src.license_guard import check_license
        from src.report_export import export_report_to_json
    except ValueError as exc:
        return {"ok": False, "message": str(exc)}

    progress("Vérification de la licence…")
    license_result = check_license(license_key, activate=True)
    if not license_result.get("allowed", False):
        reason = license_result.get("reason", "licence invalide")
        return {"ok": False, "message": f"Licence refusée : {reason}"}

    progress("Audit en cours… cela peut prendre quelques minutes.")
    report = run_audit_isolated()

    local_path = config_dir() / "dernier_rapport.json"
    try:
        export_report_to_json(report, str(local_path))
    except OSError:
        local_path = None

    score = report.get("score")
    summary = report.get("summary") or {}
    warning = ""
    if summary.get("score_reliable") is False:
        warning = (
            "\nAttention : tous les contrôles n'ont pas pu être exécutés. "
            "Relancez le programme en tant qu'administrateur."
        )

    device_id = license_result.get("device_id")
    if not device_id:
        return {
            "ok": False, "score": score,
            "message": "Audit terminé, mais l'identifiant de l'appareil est indisponible : rapport non envoyé." + warning,
        }

    progress("Envoi du rapport…")
    submission = submit_audit_report(license_key, device_id, report)
    if not submission.get("saved", False):
        error = submission.get("error", "erreur inconnue")
        return {
            "ok": False, "score": score,
            "message": f"Audit terminé (score {score}/100), mais l'envoi a échoué : {error}" + warning,
        }

    return {
        "ok": True, "score": score,
        "message": f"Audit terminé. Score : {score}/100.\nLe rapport est dans votre tableau de bord SystAudit." + warning,
    }


def main():
    import tkinter as tk
    from tkinter import ttk

    config = load_config()
    server_url = resolve_server_url(config)
    events = queue.Queue()

    root = tk.Tk()
    root.title("SystAudit — Audit de sécurité")
    root.geometry("500x330")
    root.resizable(False, False)

    frame = ttk.Frame(root, padding=18)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text="Audit de sécurité de ce PC", font=("Segoe UI", 14, "bold")).pack(anchor="w")
    ttk.Label(
        frame,
        text="Collez la clé de licence affichée dans votre tableau de bord SystAudit.",
        wraplength=450,
    ).pack(anchor="w", pady=(6, 10))

    key_var = tk.StringVar(value=config.get("license_key", ""))
    remember_var = tk.BooleanVar(value=bool(config.get("license_key")))
    entry = ttk.Entry(frame, textvariable=key_var, show="•", width=52)
    entry.pack(anchor="w")
    ttk.Checkbutton(frame, text="Mémoriser la clé sur ce PC", variable=remember_var).pack(anchor="w", pady=(6, 10))

    button = ttk.Button(frame, text="Lancer l'audit")
    button.pack(anchor="w")
    bar = ttk.Progressbar(frame, mode="indeterminate", length=450)
    bar.pack(anchor="w", pady=(12, 6))
    status = tk.StringVar(value="Prêt.")
    state = {"text": "Prêt.", "started": None}
    ttk.Label(frame, textvariable=status, wraplength=450, justify="left").pack(anchor="w")

    def poll():
        try:
            while True:
                kind, payload = events.get_nowait()
                if kind == "progress":
                    state["text"] = payload
                else:
                    bar.stop()
                    button.config(state="normal")
                    status.set(payload["message"])
                    return
        except queue.Empty:
            pass
        elapsed = int(time.time() - state["started"])
        status.set(f"{state['text']}  ({elapsed // 60} min {elapsed % 60:02d} s)")
        root.after(200, poll)

    def start():
        key = key_var.get().strip()
        new_config = dict(config)
        if remember_var.get() and key:
            new_config["license_key"] = key
        else:
            new_config.pop("license_key", None)
        try:
            save_config(new_config)
        except OSError:
            pass
        button.config(state="disabled")
        bar.start(12)
        state["text"] = "Démarrage…"
        state["started"] = time.time()
        status.set("Démarrage…")

        def worker():
            try:
                result = run_client_audit(key, server_url, lambda m: events.put(("progress", m)))
            except Exception as exc:  # affiche l'erreur au lieu de fermer la fenetre
                result = {"ok": False, "message": f"Erreur inattendue : {exc}"}
            events.put(("done", result))

        threading.Thread(target=worker, daemon=True).start()
        root.after(200, poll)

    button.config(command=start)
    root.mainloop()