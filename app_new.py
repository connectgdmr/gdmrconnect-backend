"""
app_new.py — GDMR Connect
============================
Application factory.  This replaces the 8000-line monolithic app.py
with a clean Blueprint-based structure.

Usage (production):
    gunicorn app_new:app

Usage (development):
    python app_new.py
"""

import os
import gzip
import cloudinary
from flask import Flask, request, jsonify, send_from_directory
from werkzeug.exceptions import HTTPException
from flask_cors import CORS
from werkzeug.middleware.proxy_fix import ProxyFix
from dotenv import load_dotenv

from config import SECRET_KEY, CORS_ORIGINS, STRICT_SECRET
from extensions import bcrypt, limiter
from database import db, mongo_client  # db import is also for side-effect (indexes, migration)


def create_app():
    load_dotenv()

    app = Flask(__name__)

    # ── Security ──────────────────────────────────────────────────────────────
    if not SECRET_KEY or SECRET_KEY == "replace-this-secret-with-a-secure-key-in-production":
        raise RuntimeError(
            "SECRET_KEY environment variable is not set or is using the insecure default. "
            "Set a strong random value (32+ chars) in your Railway environment variables."
        )
    # A short secret makes login tokens guessable offline. We don't crash a working
    # deployment over it, but say so loudly; STRICT_SECRET=1 turns it into a hard error.
    if len(SECRET_KEY) < 32:
        msg = "SECRET_KEY is shorter than 32 characters — replace it with a long random value (e.g. 64 hex characters)."
        if STRICT_SECRET:
            raise RuntimeError(msg)
        print("WARNING: " + msg)
    app.config["SECRET_KEY"]        = SECRET_KEY
    app.config["BCRYPT_LOG_ROUNDS"] = 12
    # Largest request the server will read at all (uploads are limited more tightly per route).
    app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024

    # ── Reverse-proxy (Railway) ───────────────────────────────────────────────
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    # ── Extensions ────────────────────────────────────────────────────────────
    bcrypt.init_app(app)
    limiter.init_app(app)

    @limiter.request_filter
    def _exempt_options():
        """OPTIONS preflight must never be rate-limited."""
        return request.method == "OPTIONS"

    # ── CORS ──────────────────────────────────────────────────────────────────
    CORS(app, resources={
        r"/*": {
            "origins":             CORS_ORIGINS,   # only our own website(s) — see config.CORS_ORIGINS
            "supports_credentials": False,
            "allow_headers":       ["Content-Type", "Authorization"],
            "methods":             ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            "max_age":             3600,
        }
    })

    # ── Cloudinary ────────────────────────────────────────────────────────────
    try:
        cloudinary.config(
            cloud_name = os.getenv("CLOUDINARY_CLOUD_NAME"),
            api_key    = os.getenv("CLOUDINARY_API_KEY"),
            api_secret = os.getenv("CLOUDINARY_API_SECRET"),
        )
        print("Cloudinary configured successfully.")
    except Exception as e:
        print(f"Warning: Cloudinary configuration failed. Error: {e}")

    # ── Demo deployment: no real uploads leave the box ────────────────────────
    from config import DEMO_MODE, DEMO_PLACEHOLDER_URL
    if DEMO_MODE:
        import cloudinary.uploader as _cu
        def _fake_upload(*_a, **_k):
            return {"secure_url": DEMO_PLACEHOLDER_URL, "url": DEMO_PLACEHOLDER_URL, "public_id": "demo/placeholder"}
        _cu.upload = _fake_upload
        _cu.destroy = lambda *_a, **_k: {"result": "ok"}
        print("DEMO_MODE on: uploads stubbed, emails suppressed, scheduler off.")

        @app.route("/api/demo-info")
        def _demo_info():
            return jsonify({"demo": True}), 200

    # ── request size, security headers, clean errors ─────────────────────────
    @app.before_request
    def _limit_json_size():
        # A JSON body is a few KB in normal use; refuse anything over 2 MB before parsing it.
        if request.is_json and (request.content_length or 0) > 2 * 1024 * 1024:
            return jsonify({"message": "Request too large."}), 413

    @app.after_request
    def _security_headers(response):
        h = response.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.is_secure:
            h.setdefault("Strict-Transport-Security", "max-age=31536000")
        if response.content_type and response.content_type.startswith("application/json"):
            h.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        if request.path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")   # private data should not sit in shared caches
        return response

    @app.errorhandler(HTTPException)
    def _http_error(e):
        if not e.code or e.code < 400:
            return e
        return jsonify({"message": e.name}), e.code

    @app.errorhandler(Exception)
    def _unexpected_error(e):
        # Log the details for us, show the caller nothing technical.
        app.logger.exception("Unhandled error on %s %s", request.method, request.path)
        return jsonify({"message": "Something went wrong. Please try again."}), 500

    # ── gzip compression ──────────────────────────────────────────────────────
    @app.after_request
    def _gzip_response(response):
        if (
            "gzip" in request.headers.get("Accept-Encoding", "")
            and response.status_code == 200
            and response.content_type.startswith(("application/json", "text/"))
            and response.content_length
            and response.content_length > 500
        ):
            data = gzip.compress(response.get_data(), compresslevel=6)
            response.set_data(data)
            response.headers["Content-Encoding"]   = "gzip"
            response.headers["Content-Length"]     = len(data)
            response.headers["Vary"]               = "Accept-Encoding"
        return response

    # ── Health check ──────────────────────────────────────────────────────────
    @app.route("/")
    def home():
        return "GDMR Connect Backend is running normally ✅", 200

    @app.route("/health")
    def health():
        return jsonify({"status": "ok"}), 200

    @app.route("/api/health", methods=["GET"])
    def health_check():
        try:
            mongo_client.admin.command("ping")
            return jsonify({"status": "ok", "db": "connected"}), 200
        except Exception as e:
            return jsonify({"status": "error", "db": "disconnected", "detail": str(e)}), 503

    # ── Local file uploads (fallback for anything not stored on Cloudinary) ────
    @app.route("/uploads/<path:filename>")
    def serve_upload(filename):
        uploads_dir = os.path.join(os.getcwd(), "uploads")
        return send_from_directory(uploads_dir, filename)

    # ── Static / SPA file serving ─────────────────────────────────────────────
    # Uncomment if you serve a built React app from this same process.
    # @app.route("/", defaults={"path": ""})
    # @app.route("/<path:path>")
    # def serve_spa(path):
    #     if path and os.path.exists(os.path.join(app.static_folder, path)):
    #         return send_from_directory(app.static_folder, path)
    #     return send_from_directory(app.static_folder, "index.html")

    # ── Blueprints ────────────────────────────────────────────────────────────
    from routes.auth          import bp as auth_bp
    from routes.employees     import bp as employees_bp
    from routes.access        import bp as access_bp
    from routes.pms           import bp as pms_bp
    from routes.pms_compliance import bp as pms_compliance_bp
    from routes.biometric     import bp as biometric_bp
    from routes.attendance    import bp as attendance_bp
    from routes.leaves        import bp as leaves_bp
    from routes.assistant     import bp as assistant_bp
    from routes.assets        import bp as assets_bp
    from routes.announcements import bp as announcements_bp
    from routes.notifications import bp as notifications_bp
    from routes.stats         import bp as stats_bp
    from routes.assessment    import bp as assessment_bp
    from routes.lms           import bp as lms_bp
    from routes.career        import bp as career_bp
    from routes.payroll       import bp as payroll_bp
    from routes.work_plans    import bp as work_plans_bp
    from routes.clients       import bp as clients_bp
    from routes.work_tasks    import bp as work_tasks_bp
    from routes.work_board    import bp as work_board_bp
    from routes.sales         import bp as sales_bp
    from routes.ats           import bp as ats_bp
    from routes.achievements  import bp as achievements_bp
    from routes.goals         import bp as goals_bp
    from routes.mfa           import bp as mfa_bp
    from routes.certificates  import bp as certificates_bp
    from routes.chat          import bp as chat_bp
    from routes.calendar      import bp as calendar_bp
    from routes.attendance_reports import bp as attendance_reports_bp

    for bp in (
        auth_bp, employees_bp, access_bp, pms_bp, pms_compliance_bp, attendance_bp,
        leaves_bp, assistant_bp, assets_bp, announcements_bp,
        notifications_bp, stats_bp, assessment_bp, lms_bp,
        career_bp, payroll_bp, work_plans_bp, work_tasks_bp, work_board_bp, sales_bp, clients_bp,
        ats_bp, achievements_bp, goals_bp, certificates_bp, mfa_bp, chat_bp, calendar_bp,
        attendance_reports_bp, biometric_bp,
    ):
        app.register_blueprint(bp)

    from config import DEMO_MODE as _DEMO
    if _DEMO:                          # aieque HRIS extensions: demo deployment only, never on production GDMR Connect
        from routes.hris import bp as hris_bp
        app.register_blueprint(hris_bp)

    # ── Background scheduler ──────────────────────────────────────────────────
    # NOT started here anymore — create_app() now runs once per gunicorn
    # worker process, and starting the scheduler per-worker would fire every
    # cron job (reminder/digest emails) once per worker. In production,
    # gunicorn.conf.py's when_ready hook starts it exactly once, in the
    # master process, before any workers are forked. The dev-server entry
    # point below starts it directly since gunicorn isn't in the picture then.

    return app


# Entry point
app = create_app()

from config import DEMO_INMEMORY
if DEMO_INMEMORY:                      # demo only: fill the in-memory database once at startup
    from tools.seed_demo import seed_minimal
    seed_minimal(app, db)

if __name__ == "__main__":
    # Dev server only (`python app_new.py`) — production uses gunicorn,
    # which starts the scheduler itself via gunicorn.conf.py's when_ready.
    # WERKZEUG_RUN_MAIN guards against Flask's reloader spawning a child
    # process and starting a second, duplicate scheduler.
    if os.environ.get("WERKZEUG_RUN_MAIN") != "false":
        from jobs.scheduler import start_scheduler
        start_scheduler()
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
