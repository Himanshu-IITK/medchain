"""
MedChain - Blockchain-Based Medical Record Management System
Flask web app. Run:  python app.py   ->  http://127.0.0.1:5000
"""
import hashlib
import io
import json
import os
import time
import uuid
from datetime import datetime
from functools import wraps

from cryptography.fernet import Fernet, InvalidToken
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

import database
from blockchain import Blockchain, ChainError

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("MEDCHAIN_DATA", os.path.join(BASE, "data"))
FILES = os.path.join(DATA, "files")
os.makedirs(FILES, exist_ok=True)
DB_PATH = os.path.join(DATA, "medchain.db")
ALLOWED_EXT = {"pdf", "png", "jpg", "jpeg", "txt"}
RECORD_TYPES = ["Prescription", "Test Report", "Medical History", "Other"]


def _load_secret(name, factory):
    path = os.path.join(DATA, name)
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(factory())
    with open(path, "rb") as f:
        return f.read()


app = Flask(__name__)
app.secret_key = _load_secret("flask.key", lambda: os.urandom(32).hex().encode())
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB uploads
fernet = Fernet(_load_secret("fernet.key", Fernet.generate_key))
chain = Blockchain(os.path.join(DATA, "blockchain.json"), difficulty=3)
database.init_db(DB_PATH)


# ------------------------------------------------------------------ helpers
def db():
    if "db" not in g:
        g.db = database.connect(DB_PATH)
    return g.db


@app.teardown_appcontext
def close_db(_):
    con = g.pop("db", None)
    if con:
        con.close()


def current_user():
    if "uid" not in session:
        return None
    if "user" not in g:
        g.user = db().execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
    return g.user


def login_required(role=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            u = current_user()
            if u is None:
                session.clear()
                return redirect(url_for("login"))
            if role and u["role"] != role:
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


@app.context_processor
def inject():
    return {"user": current_user()}


@app.template_filter("dt")
def fmt_dt(ts):
    return datetime.fromtimestamp(ts).strftime("%d %b %Y, %H:%M")


def names(ids):
    ids = list({i for i in ids if i is not None})
    if not ids:
        return {}
    rows = db().execute(
        f"SELECT id,name FROM users WHERE id IN ({','.join('?' * len(ids))})", ids).fetchall()
    return {r["id"]: r["name"] for r in rows}


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def meta_hash(title, description, file_name):
    return sha256(json.dumps([title, description, file_name]).encode())


def read_decrypted(record_id):
    path = os.path.join(FILES, record_id + ".enc")
    if not os.path.exists(path):
        return None
    try:
        with open(path, "rb") as f:
            return fernet.decrypt(f.read())
    except InvalidToken:
        return False  # file exists but was modified


def build_records(patient_id):
    """Join on-chain entries with off-chain metadata and verify integrity."""
    entries = chain.records_for_patient(patient_id)
    nm = names([e["uploader_id"] for e in entries])
    out = []
    for e in entries:
        meta = db().execute("SELECT * FROM records WHERE record_id=?", (e["record_id"],)).fetchone()
        data = read_decrypted(e["record_id"])
        if meta is None or data is None:
            status = "missing"
        elif data is False or sha256(data) != e["file_hash"] or meta_hash(
                meta["title"], meta["description"], meta["file_name"]) != e["meta_hash"]:
            status = "tampered"
        else:
            status = "verified"
        out.append({
            "record_id": e["record_id"], "record_type": e["record_type"],
            "title": meta["title"] if meta else "(metadata missing)",
            "description": meta["description"] if meta else "",
            "file_name": meta["file_name"] if meta else "",
            "uploader": nm.get(e["uploader_id"], "Unknown"),
            "ts": e["timestamp"], "block_index": e["block_index"],
            "file_hash": e["file_hash"], "status": status,
        })
    return out[::-1]


def describe_log(entries):
    ids = []
    for e in entries:
        ids += [e.get("actor_id"), e.get("doctor_id")]
    nm = names(ids)
    n = lambda i: nm.get(i, f"User #{i}")
    rows = []
    for e in entries:
        t = e["type"]
        if t == "RECORD_ADDED":
            text = f"{n(e['actor_id'])} added a {e['record_type']}"
        elif t == "ACCESS_GRANTED":
            text = f"Access granted to Dr. {n(e['doctor_id'])}"
        elif t == "ACCESS_REVOKED":
            text = f"Access revoked from Dr. {n(e['doctor_id'])}"
        else:
            text = f"{n(e['actor_id'])} opened a record"
        rows.append({"text": text, "ts": e["timestamp"], "block": e["block_index"], "type": t})
    return rows[::-1]


def can_view_patient(u, patient_id):
    if u["role"] == "patient":
        return u["id"] == patient_id
    return chain.has_access(patient_id, u["id"])


# ------------------------------------------------------------------- auth
@app.route("/")
def index():
    return redirect(url_for("dashboard")) if current_user() else render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role")
        if not name or not username or role not in ("patient", "doctor"):
            flash("Please fill in all fields.", "error")
        elif len(password) < 6:
            flash("Password must be at least 6 characters.", "error")
        elif db().execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            flash("That username is already taken.", "error")
        else:
            db().execute(
                "INSERT INTO users(name,username,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                (name, username, generate_password_hash(password), role, time.time()))
            db().commit()
            flash("Account created. Please log in.", "success")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = db().execute("SELECT * FROM users WHERE username=?",
                           (request.form.get("username", "").strip().lower(),)).fetchone()
        if row and check_password_hash(row["password_hash"], request.form.get("password", "")):
            session.clear()
            session["uid"] = row["id"]
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# -------------------------------------------------------------- dashboards
@app.route("/dashboard")
@login_required()
def dashboard():
    u = current_user()
    ok, msg = chain.validate()
    if u["role"] == "patient":
        granted = chain.doctors_with_access(u["id"])
        doctors = db().execute(
            "SELECT id,name,username FROM users WHERE role='doctor' ORDER BY name").fetchall()
        return render_template(
            "patient_dashboard.html", chain_ok=ok, chain_msg=msg,
            records=build_records(u["id"]),
            with_access=[d for d in doctors if d["id"] in granted],
            can_grant=[d for d in doctors if d["id"] not in granted],
            log=describe_log(chain.audit_log(u["id"]))[:12])
    pids = chain.patients_for_doctor(u["id"])
    nm = names(pids)
    patients = [{"id": p, "name": nm.get(p, f"User #{p}"),
                 "count": len(chain.records_for_patient(p))} for p in pids]
    return render_template("doctor_dashboard.html", chain_ok=ok, chain_msg=msg, patients=patients)


# ------------------------------------------------------- access management
@app.route("/access/<action>", methods=["POST"])
@login_required("patient")
def access(action):
    u = current_user()
    try:
        doctor_id = int(request.form.get("doctor_id", ""))
    except ValueError:
        abort(400)
    doc = db().execute("SELECT * FROM users WHERE id=? AND role='doctor'", (doctor_id,)).fetchone()
    if not doc or action not in ("grant", "revoke"):
        abort(400)
    already = chain.has_access(u["id"], doctor_id)
    if (action == "grant") == already:
        flash("Nothing to change.", "error")
        return redirect(url_for("dashboard"))
    try:
        chain.add_transaction({
            "type": "ACCESS_GRANTED" if action == "grant" else "ACCESS_REVOKED",
            "patient_id": u["id"], "doctor_id": doctor_id, "actor_id": u["id"]})
        flash(f"Access {'granted to' if action == 'grant' else 'revoked from'} Dr. {doc['name']} "
              "(recorded on the blockchain).", "success")
    except ChainError as e:
        flash(str(e), "error")
    return redirect(url_for("dashboard"))


# ----------------------------------------------------------------- records
@app.route("/upload", methods=["GET", "POST"])
@login_required()
def upload():
    u = current_user()
    if u["role"] == "doctor":
        pids = chain.patients_for_doctor(u["id"])
        nm = names(pids)
        choices = [{"id": p, "name": nm.get(p, f"User #{p}")} for p in pids]
    else:
        choices = [{"id": u["id"], "name": u["name"] + " (myself)"}]

    if request.method == "POST":
        try:
            patient_id = int(request.form.get("patient_id", ""))
        except ValueError:
            abort(400)
        if patient_id not in {c["id"] for c in choices}:
            abort(403)
        rtype = request.form.get("record_type")
        title = request.form.get("title", "").strip()
        desc = request.form.get("description", "").strip()
        notes = request.form.get("notes", "").strip()
        f = request.files.get("file")
        if rtype not in RECORD_TYPES or not title:
            flash("Title and record type are required.", "error")
            return render_template("upload.html", choices=choices, types=RECORD_TYPES)
        if f and f.filename:
            file_name = secure_filename(f.filename)
            if file_name.rsplit(".", 1)[-1].lower() not in ALLOWED_EXT:
                flash("Allowed files: " + ", ".join(sorted(ALLOWED_EXT)), "error")
                return render_template("upload.html", choices=choices, types=RECORD_TYPES)
            data = f.read()
        elif notes:
            file_name, data = "notes.txt", notes.encode()
        else:
            flash("Attach a file or type some notes.", "error")
            return render_template("upload.html", choices=choices, types=RECORD_TYPES)

        rid = uuid.uuid4().hex
        path = os.path.join(FILES, rid + ".enc")
        with open(path, "wb") as out:
            out.write(fernet.encrypt(data))           # encrypted at rest
        try:
            chain.add_transaction({                    # only hashes go on-chain
                "type": "RECORD_ADDED", "record_id": rid, "patient_id": patient_id,
                "uploader_id": u["id"], "actor_id": u["id"], "record_type": rtype,
                "file_hash": sha256(data), "meta_hash": meta_hash(title, desc, file_name)})
        except ChainError as e:
            os.remove(path)
            flash(str(e), "error")
            return render_template("upload.html", choices=choices, types=RECORD_TYPES)
        db().execute("INSERT INTO records VALUES(?,?,?,?)", (rid, title, desc, file_name))
        db().commit()
        flash("Record encrypted, stored and its fingerprint added to the blockchain.", "success")
        return redirect(url_for("dashboard") if u["role"] == "patient"
                        else url_for("patient_records", patient_id=patient_id))
    return render_template("upload.html", choices=choices, types=RECORD_TYPES)


@app.route("/patient/<int:patient_id>")
@login_required()
def patient_records(patient_id):
    u = current_user()
    if not can_view_patient(u, patient_id):
        abort(403)
    p = db().execute("SELECT name FROM users WHERE id=?", (patient_id,)).fetchone()
    if not p:
        abort(404)
    return render_template("patient_records.html", patient_id=patient_id, patient_name=p["name"],
                           records=build_records(patient_id))


@app.route("/record/<record_id>/download")
@login_required()
def download(record_id):
    u = current_user()
    entry = chain.get_record(record_id)
    if not entry:
        abort(404)
    if not can_view_patient(u, entry["patient_id"]):
        abort(403)
    data = read_decrypted(record_id)
    if data is None or data is False or sha256(data) != entry["file_hash"]:
        flash("Integrity check FAILED: this file does not match its blockchain fingerprint.", "error")
        return redirect(request.referrer or url_for("dashboard"))
    try:
        chain.add_transaction({"type": "RECORD_ACCESSED", "record_id": record_id,
                               "patient_id": entry["patient_id"], "actor_id": u["id"]})
    except ChainError as e:
        flash(str(e), "error")
        return redirect(url_for("dashboard"))
    meta = db().execute("SELECT file_name FROM records WHERE record_id=?", (record_id,)).fetchone()
    return send_file(io.BytesIO(data), as_attachment=True,
                     download_name=meta["file_name"] if meta else "record")


# -------------------------------------------------------- blockchain viewer
@app.route("/chain")
@login_required()
def view_chain():
    ok, msg = chain.validate()
    bad = {i for i, _ in chain.check()}
    blocks = [{"b": b, "bad": b.index in bad} for b in reversed(chain.chain)]
    return render_template("chain.html", blocks=blocks, chain_ok=ok, chain_msg=msg,
                           difficulty=chain.difficulty)


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, msg="You are not authorised to view this."), 403


@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, msg="Page not found."), 404


@app.errorhandler(413)
def too_big(_):
    return render_template("error.html", code=413, msg="File too large (max 10 MB)."), 413


if __name__ == "__main__":
    app.run(debug=True)
