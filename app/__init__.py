import logging
import os
import secrets
import threading

from flask import Flask

from .db import DATA_DIR, init_db


def _secret_key():
    env = os.environ.get("SECRET_KEY")
    if env:
        return env
    os.makedirs(DATA_DIR, exist_ok=True)
    path = os.path.join(DATA_DIR, ".secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


def create_app(start_scheduler=None):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = Flask(__name__)
    app.config["SECRET_KEY"] = _secret_key()
    app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    from datetime import timedelta
    from .security import SessionInterface, add_headers
    app.session_interface = SessionInterface()
    # Duración máxima de una sesión; la caducidad por inactividad se controla en cada petición
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=24)
    app.after_request(add_headers)
    with app.app_context():
        init_db()

    from .routes import bp
    app.register_blueprint(bp)

    if start_scheduler is None:
        start_scheduler = os.environ.get("RUN_SCHEDULER", "1") == "1"
    if start_scheduler:
        from .nvd import scheduler_loop
        threading.Thread(target=scheduler_loop, daemon=True, name="scheduler").start()
        from .notify import digest_loop
        threading.Thread(target=digest_loop, daemon=True, name="digest").start()
    return app
