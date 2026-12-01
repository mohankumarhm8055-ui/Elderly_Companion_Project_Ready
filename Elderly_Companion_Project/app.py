import os
from datetime import datetime
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, flash, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-this-secret-before-deployment")
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL", "sqlite:///" + os.path.join(os.path.dirname(__file__), "elderly.db")
)
# Some hosting providers supply postgres://; SQLAlchemy expects postgresql://
if app.config["SQLALCHEMY_DATABASE_URI"].startswith("postgres://"):
    app.config["SQLALCHEMY_DATABASE_URI"] = app.config["SQLALCHEMY_DATABASE_URI"].replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to continue."


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(160), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False)  # elderly or caregiver

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class CaregiverLink(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    caregiver_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    elderly_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)


class CheckIn(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    feeling = db.Column(db.String(100))
    sleep = db.Column(db.String(100))
    medicine = db.Column(db.String(100))
    meals = db.Column(db.String(100))
    assistance = db.Column(db.String(500))
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class EmergencyAlert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    message = db.Column(db.String(500), default="Emergency assistance requested")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    acknowledged = db.Column(db.Boolean, default=False, nullable=False)


class Medication(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    medicine_name = db.Column(db.String(160), nullable=False)
    reminder_time = db.Column(db.String(40))
    instructions = db.Column(db.String(500))
    completed = db.Column(db.Boolean, default=False, nullable=False)


class Notification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    message = db.Column(db.String(500), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    is_read = db.Column(db.Boolean, default=False, nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def role_required(role):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if current_user.role != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.route("/")
def home():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        if not name or not email or len(password) < 6 or role not in ("elderly", "caregiver"):
            flash("Enter all details. Password must be at least 6 characters.")
            return render_template("register.html")
        if User.query.filter_by(email=email).first():
            flash("An account with this email already exists.")
            return render_template("register.html")
        user = User(name=name, email=email, role=role)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        login_user(user)
        flash("Account created successfully.")
        return redirect(url_for("dashboard"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()
        if user and user.check_password(password):
            login_user(user)
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.")
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out.")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    if current_user.role == "elderly":
        medicines = Medication.query.filter_by(user_id=current_user.id).all()
        return render_template("elderly_dashboard.html", user=current_user, medicines=medicines)
    if current_user.role == "caregiver":
        links = CaregiverLink.query.filter_by(caregiver_id=current_user.id).all()
        elderly_ids = [link.elderly_id for link in links]
        members = User.query.filter(User.id.in_(elderly_ids)).all() if elderly_ids else []
        alerts = EmergencyAlert.query.filter(EmergencyAlert.user_id.in_(elderly_ids), EmergencyAlert.acknowledged.is_(False)).order_by(EmergencyAlert.created_at.desc()).all() if elderly_ids else []
        return render_template("caregiver_dashboard.html", user=current_user, members=members, alerts=alerts)
    abort(403)


@app.route("/checkin", methods=["GET", "POST"])
@role_required("elderly")
def checkin():
    if request.method == "POST":
        record = CheckIn(
            user_id=current_user.id,
            feeling=request.form.get("feeling", "").strip(),
            sleep=request.form.get("sleep", "").strip(),
            medicine=request.form.get("medicine", "").strip(),
            meals=request.form.get("meals", "").strip(),
            assistance=request.form.get("assistance", "").strip()
        )
        db.session.add(record)
        links = CaregiverLink.query.filter_by(elderly_id=current_user.id).all()
        for link in links:
            db.session.add(Notification(user_id=link.caregiver_id, message=f"{current_user.name} submitted a wellness check-in."))
        db.session.commit()
        flash("Your wellness check-in has been submitted.")
        return redirect(url_for("dashboard"))
    return render_template("checkin.html")


@app.route("/sos", methods=["POST"])
@role_required("elderly")
def sos():
    message = request.form.get("message", "").strip() or "Emergency assistance requested"
    alert = EmergencyAlert(user_id=current_user.id, message=message)
    db.session.add(alert)
    links = CaregiverLink.query.filter_by(elderly_id=current_user.id).all()
    for link in links:
        db.session.add(Notification(user_id=link.caregiver_id, message=f"EMERGENCY from {current_user.name}: {message}"))
    db.session.commit()
    flash("Emergency alert sent to your linked caregiver(s).")
    return redirect(url_for("dashboard"))


@app.route("/link_elderly", methods=["GET", "POST"])
@role_required("caregiver")
def link_elderly():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        elderly = User.query.filter_by(email=email, role="elderly").first()
        if not elderly:
            flash("Elderly account not found.")
            return redirect(url_for("link_elderly"))
        existing = CaregiverLink.query.filter_by(caregiver_id=current_user.id, elderly_id=elderly.id).first()
        if existing:
            flash("Account already linked!")
            return redirect(url_for("dashboard"))
        db.session.add(CaregiverLink(caregiver_id=current_user.id, elderly_id=elderly.id))
        db.session.add(Notification(user_id=current_user.id, message=f"You linked {elderly.name}'s account."))
        db.session.commit()
        flash("Elderly account linked successfully!")
        return redirect(url_for("dashboard"))
    return render_template("link_elderly.html")


@app.route("/elderly_updates/<int:elderly_id>")
@role_required("caregiver")
def elderly_updates(elderly_id):
    link = CaregiverLink.query.filter_by(caregiver_id=current_user.id, elderly_id=elderly_id).first()
    if not link:
        abort(403)
    elderly = db.session.get(User, elderly_id)
    if not elderly:
        abort(404)
    records = CheckIn.query.filter_by(user_id=elderly_id).order_by(CheckIn.created_at.desc()).all()
    return render_template("elderly_updates.html", elderly=elderly, records=records)


@app.route("/medications", methods=["GET", "POST"])
@role_required("elderly")
def medications():
    if request.method == "POST":
        medicine_name = request.form.get("medicine_name", "").strip()
        if not medicine_name:
            flash("Please enter a medicine name.")
        else:
            item = Medication(
                user_id=current_user.id,
                medicine_name=medicine_name,
                reminder_time=request.form.get("reminder_time", "").strip(),
                instructions=request.form.get("instructions", "").strip()
            )
            db.session.add(item)
            db.session.commit()
            flash("Medication added.")
        return redirect(url_for("medications"))
    medicines = Medication.query.filter_by(user_id=current_user.id).order_by(Medication.id.desc()).all()
    return render_template("medications.html", medicines=medicines)


@app.route("/complete_medicine/<int:medicine_id>", methods=["POST"])
@role_required("elderly")
def complete_medicine(medicine_id):
    item = db.session.get(Medication, medicine_id)
    if not item or item.user_id != current_user.id:
        abort(404)
    item.completed = True
    db.session.commit()
    flash("Medication marked as taken.")
    return redirect(url_for("medications"))


@app.route("/notifications")
@role_required("caregiver")
def notifications():
    items = Notification.query.filter_by(user_id=current_user.id).order_by(Notification.created_at.desc()).all()
    return render_template("notifications.html", notifications=items)


@app.route("/mark_notification_read/<int:notification_id>", methods=["POST"])
@role_required("caregiver")
def mark_notification_read(notification_id):
    item = db.session.get(Notification, notification_id)
    if not item or item.user_id != current_user.id:
        abort(404)
    item.is_read = True
    db.session.commit()
    return redirect(url_for("notifications"))


with app.app_context():
    db.create_all()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
