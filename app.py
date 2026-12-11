
"""Flask routes for PII Shield scanning and account authentication."""

from __future__ import annotations

import io
import secrets
import sqlite3
from functools import wraps

from flask import (
    Flask,
    current_app,
    flash,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFError, CSRFProtect, generate_csrf
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge
from werkzeug.security import check_password_hash

from auth import (
    create_user,
    get_user_by_email,
    get_user_scan_history,
    init_database,
    save_scan,
)
from config import Config
from detection import detect_pii
from redaction import get_entity_summary, redact_text
from utils import (
    InvalidTextFileError,
    NoFileSelectedError,
    UnsupportedFileTypeError,
    UploadTooLargeError,
    read_uploaded_text,
)

csrf = CSRFProtect()


def login_required(view):
    """Restrict a route to authenticated users."""

    @wraps(view)
    def wrapped_view(**kwargs):
        if not session.get("user_id"):
            flash("Please log in to access the scanner.", "info")
            return redirect(url_for("login", next=request.path))
        return view(**kwargs)

    return wrapped_view


def calculate_privacy_risk(detections):
    """Calculate a heuristic privacy risk score from detected PII types."""

    risk_weights = {
        "IN_AADHAAR": 25,
        "IN_PAN": 20,
        "EMAIL_ADDRESS": 12,
        "PHONE_NUMBER": 12,
        "PERSON": 8,
        "LOCATION": 6,
        "IP_ADDRESS": 5,
        "DATE_TIME": 3,
        "URL": 2,
    }

    total_score = sum(
        risk_weights.get(item["entity_type"], 5)
        for item in detections
    )

    score = min(total_score, 100)

    if score < 30:
        level = "Low"
    elif score < 60:
        level = "Moderate"
    else:
        level = "High"

    return {
        "score": score,
        "level": level,
    }


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the Flask application."""

    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)

    if not app.config.get("SECRET_KEY"):
        if app.config["APP_ENV"] == "production":
            raise RuntimeError(
                "Set FLASK_SECRET_KEY before starting in production."
            )
        app.config["SECRET_KEY"] = secrets.token_urlsafe(32)

    init_database(app.config["DATABASE_PATH"])
    csrf.init_app(app)

    @app.context_processor
    def provide_template_context() -> dict[str, object]:
        return {
            "csrf_token": generate_csrf,
            "logged_in": bool(session.get("user_id")),
            "session_user_name": session.get("user_name"),
        }

    def render_home(message: str | None = None, status: int = 200):
        return render_template("index.html", error_message=message), status

    @app.get("/signup")
    def signup():
        if session.get("user_id"):
            return redirect(url_for("home"))
        return render_template("signup.html")

    @app.post("/signup")
    def signup_post():
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(name) < 2:
            flash(
                "Please enter your name (at least 2 characters).",
                "error",
            )
            return render_template("signup.html"), 400

        if "@" not in email or "." not in email.rsplit("@", 1)[-1]:
            flash("Please enter a valid email address.", "error")
            return render_template("signup.html"), 400

        if len(password) < 8:
            flash(
                "Password must contain at least 8 characters.",
                "error",
            )
            return render_template("signup.html"), 400

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("signup.html"), 400

        try:
            create_user(
                app.config["DATABASE_PATH"],
                name,
                email,
                password,
            )
        except sqlite3.IntegrityError:
            flash(
                "An account with this email already exists. Please log in.",
                "error",
            )
            return render_template("signup.html"), 409

        session.clear()
        flash(
            "Registration successful! Please log in to continue.",
            "success",
        )
        return redirect(url_for("login"))

    @app.get("/login")
    def login():
        if session.get("user_id"):
            return redirect(url_for("home"))
        return render_template("login.html")

    @app.post("/login")
    def login_post():
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = get_user_by_email(
            app.config["DATABASE_PATH"],
            email,
        )

        if not user or not check_password_hash(
            user["password_hash"],
            password,
        ):
            flash("Incorrect email or password.", "error")
            return render_template("login.html"), 401

        session.clear()
        session["user_id"] = user["id"]
        session["user_name"] = user["name"]
        session["user_email"] = user["email"]

        next_url = request.args.get("next", "")

        # Only allow local relative redirects to avoid open redirects.
        if next_url.startswith("/") and not next_url.startswith("//"):
            return redirect(next_url)

        return redirect(url_for("home"))

    @app.post("/logout")
    @login_required
    def logout():
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def home():
        """Render the text-entry and document-upload page."""
        return render_template("index.html")

    @app.get("/history")
    @login_required
    def history():
        """Display the signed-in user's recent redacted scans."""

        scans = get_user_scan_history(
            app.config["DATABASE_PATH"],
            session["user_id"],
        )

        return render_template(
            "history.html",
            scans=scans,
        )

    @app.post("/scan")
    @login_required
    def scan():
        """Validate input, detect and redact PII, then render results."""

        pasted_text = request.form.get("text", "")

        if not isinstance(pasted_text, str):
            return render_home("Text input must be plain text.", 400)

        uploads = request.files.getlist("file")

        if len(uploads) > 1:
            return render_home(
                "Upload only one document at a time.",
                400,
            )

        uploaded_file = uploads[0] if uploads else None
        has_selected_file = bool(
            uploaded_file and uploaded_file.filename
        )

        if has_selected_file and pasted_text.strip():
            return render_home(
                "Paste text or upload a file, but do not submit both.",
                400,
            )

        if has_selected_file:
            try:
                text = read_uploaded_text(
                    uploaded_file,
                    max_size=current_app.config["MAX_UPLOAD_SIZE"],
                    allowed_extensions=current_app.config[
                        "ALLOWED_EXTENSIONS"
                    ],
                )
            except NoFileSelectedError as exc:
                return render_home(str(exc), 400)
            except UnsupportedFileTypeError as exc:
                return render_home(str(exc), 400)
            except UploadTooLargeError as exc:
                return render_home(str(exc), 413)
            except InvalidTextFileError as exc:
                return render_home(str(exc), 400)

        elif uploaded_file is not None and not pasted_text.strip():
            return render_home("No file was selected.", 400)

        else:
            text = pasted_text

        if not text.strip():
            return render_home(
                "Enter text or select a document to scan.",
                400,
            )

        redaction_mode = request.form.get("redaction_mode", "replace")

        if redaction_mode not in {
            "replace",
            "mask",
            "partial",
            "anonymize",
        }:
            return render_home(
                "Invalid redaction mode selected.",
                400,
            )

        try:
            detections = detect_pii(text)

            sanitized_text = redact_text(
                text,
                detections,
                mode=redaction_mode,
            )

            summary = get_entity_summary(detections)
            privacy_risk = calculate_privacy_risk(detections)

        except (RuntimeError, ValueError, TypeError):
            current_app.logger.error("PII processing failed.")
            return render_home(
                "PII processing failed. Please try again.",
                500,
            )

        filename = (
            uploaded_file.filename
            if has_selected_file
            else "Pasted text"
        )

        # Save only redacted content and scan metadata.
        try:
            save_scan(
                database_path=app.config["DATABASE_PATH"],
                user_id=session["user_id"],
                filename=filename,
                redacted_text=sanitized_text,
                redaction_mode=redaction_mode,
                total_entities=summary["total_entities"],
                entity_counts=summary["entity_counts"],
                risk_score=privacy_risk["score"],
                risk_level=privacy_risk["level"],
            )

        except sqlite3.Error:
            current_app.logger.error(
                "Scan history could not be saved."
            )
            return render_home(
                "Scan completed, but history could not be saved. "
                "Please try again.",
                500,
            )

        return render_template(
            "results.html",
            original_text=text,
            redacted_text=sanitized_text,
            detections=detections,
            total_entities=summary["total_entities"],
            entity_counts=summary["entity_counts"],
            entity_types=summary["entity_types"],
            redaction_mode=redaction_mode,
            privacy_risk=privacy_risk,
        )

    @app.post("/download")
    @login_required
    def download():
        """Return submitted sanitized text as an in-memory TXT attachment."""

        sanitized_text = request.form.get("redacted_text")

        if not isinstance(sanitized_text, str) or not sanitized_text:
            return render_home(
                "There is no sanitized text to download.",
                400,
            )

        content = sanitized_text.encode("utf-8")

        if len(content) > current_app.config["MAX_UPLOAD_SIZE"]:
            return render_home(
                "The sanitized text exceeds the 2 MB download limit.",
                413,
            )

        response = make_response(
            send_file(
                io.BytesIO(content),
                mimetype="text/plain; charset=utf-8",
                as_attachment=True,
                download_name="redacted_text.txt",
                max_age=0,
            )
        )

        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(CSRFError)
    def handle_csrf_error(_error: CSRFError):
        return render_home(
            "The form could not be verified. Reload the page and try again.",
            400,
        )

    @app.errorhandler(RequestEntityTooLarge)
    def handle_request_too_large(_error: RequestEntityTooLarge):
        return render_home(
            "The submitted request exceeds the size limit.",
            413,
        )

    @app.errorhandler(Exception)
    def handle_unexpected_error(error: Exception):
        if isinstance(error, HTTPException):
            return error

        current_app.logger.error(
            "An unexpected application error occurred."
        )
        return render_home(
            "An unexpected error occurred. Please try again.",
            500,
        )

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=app.config["DEBUG"])
