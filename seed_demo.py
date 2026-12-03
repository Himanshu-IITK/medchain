"""Create demo accounts and sample data:  python seed_demo.py
Logins ->  patient1 / demo123   and   doctor1 / demo123
(Delete the data/ folder first for a completely fresh start.)"""
import io
import sqlite3

from app import DB_PATH, app


def uid(username):
    con = sqlite3.connect(DB_PATH)
    row = con.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    con.close()
    return row[0]


c = app.test_client()
c.post("/register", data={"name": "Himanshu Kumar", "username": "patient1", "password": "demo123", "role": "patient"})
c.post("/register", data={"name": "Rakesh Sharma", "username": "doctor1", "password": "demo123", "role": "doctor"})

c.post("/login", data={"username": "patient1", "password": "demo123"})
c.post("/access/grant", data={"doctor_id": uid("doctor1")})
c.get("/logout")

c.post("/login", data={"username": "doctor1", "password": "demo123"})
c.post("/upload", data={
    "patient_id": uid("patient1"), "record_type": "Prescription", "title": "Fever prescription",
    "description": "Paracetamol 500mg, 3 days", "notes": "Rx: Paracetamol 500 mg twice daily for 3 days. Rest and fluids."},
    content_type="multipart/form-data")
c.post("/upload", data={
    "patient_id": uid("patient1"), "record_type": "Test Report", "title": "CBC report",
    "file": (io.BytesIO(b"Hemoglobin 13.5 g/dL\nWBC 6800/uL\nPlatelets 250000/uL"), "cbc_report.txt")},
    content_type="multipart/form-data")
print("Demo data created. Login: patient1/demo123  or  doctor1/demo123")
