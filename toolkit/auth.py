"""Single local account with CSRF, expiring session and bounded failed logins."""

from datetime import UTC, datetime, timedelta
from functools import wraps

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from toolkit.extensions import db
from toolkit.models import Account

auth = Blueprint("auth", __name__)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        account_id = session.get("account_id")
        version = session.get("session_version")
        account = (
            db.session.get(Account, account_id)
            if type(account_id) is int and 1 <= account_id < 2**63
            else None
        )
        if account is None or type(version) is not int or version != account.session_version:
            session.clear()
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


@auth.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        account = db.session.execute(db.select(Account).limit(1)).scalar_one_or_none()
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        now = datetime.now(UTC)
        if account and account.locked_until and datetime.fromisoformat(account.locked_until) > now:
            flash("Too many failed attempts. Try again after one minute.", "error")
            return render_template("login.html"), 429
        if (
            account
            and username == account.username
            and 12 <= len(password) <= 256
            and check_password_hash(account.password_hash, password)
        ):
            account_id = account.id
            # Persist revocation before returning a new signed cookie. An atomic
            # increment also distinguishes concurrent successful login attempts.
            version = db.session.execute(
                db.update(Account)
                .where(Account.id == account_id)
                .values(
                    failed_logins=0,
                    locked_until=None,
                    session_version=Account.session_version + 1,
                )
                .returning(Account.session_version)
            ).scalar_one()
            db.session.commit()
            session.clear()
            session["account_id"] = account_id
            session["session_version"] = version
            session["username"] = account.username
            session.permanent = True
            return redirect(url_for("web.dashboard"))
        if account:
            account.failed_logins += 1
            if account.failed_logins >= 5:
                account.locked_until = (now + timedelta(minutes=1)).isoformat()
                account.failed_logins = 0
            db.session.commit()
        flash("Invalid local account credentials.", "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@auth.post("/logout")
@login_required
def logout():
    # A copied pre-logout cookie must fail even if its signature has not expired.
    # If another login already rotated the version, do not revoke that newer one.
    db.session.execute(
        db.update(Account)
        .where(
            Account.id == session["account_id"],
            Account.session_version == session["session_version"],
        )
        .values(session_version=Account.session_version + 1)
    )
    db.session.commit()
    session.clear()
    return redirect(url_for("auth.login"))
