# ⛓ MedChain: Blockchain-Based Medical Record Management System

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![Flask](https://img.shields.io/badge/Flask-3.x-lightgrey)
![Domain](https://img.shields.io/badge/Domain-Blockchain-teal)
![Status](https://img.shields.io/badge/Status-Mini%20Project-green)

**Author:** Himanshu Kumar

**Domain:** Blockchain | **Tools:** VS Code, Python

## 📌 About

MedChain is a secure healthcare web application where **patients own and control their medical records**.
Doctors upload prescriptions, test reports and medical history, while patients securely access and share
records with authorised healthcare providers. A custom-built blockchain guarantees records cannot be tampered
with, giving **transparency, privacy and security**. It reduces paperwork, improves data sharing between
hospitals and protects sensitive patient information.

## ✨ Features

- Patient and doctor roles with login and registration (passwords stored as salted hashes)
- Doctors upload prescriptions, test reports and medical history (file or typed notes)
- Patients grant or revoke doctor access at any time; unauthorised users get HTTP 403
- Custom blockchain with SHA-256 hashing, hash-linked blocks and proof-of-work mining
- Files encrypted at rest (Fernet); only hashes and numeric IDs are stored on the chain
- Integrity badge per record (verified / tampered / missing) and a live ledger viewer
- Activity log of uploads, grants, revokes and record views, all stored on the blockchain
- Unit tests for chain validity, access rules and tamper detection

## 🧱 Tech Stack

| Tool                  | Use                                 |
| --------------------- | ----------------------------------- |
| Python 3              | Core language                       |
| Flask, Jinja2         | Web framework and templates         |
| SQLite                | Users and off-chain record metadata |
| hashlib (SHA-256)     | Hashing files and blocks            |
| cryptography (Fernet) | File encryption                     |
| Werkzeug              | Password hashing                    |
| HTML, CSS             | User interface                      |
| unittest              | Testing                             |

## 🏗 Architecture

```
Browser (HTML/CSS) → Flask app.py → blockchain.py  (ledger: blockchain.json)
                                  → SQLite          (users + titles, off-chain)
                                  → data/files/*.enc (encrypted medical files)
```

## 📁 Project Structure

```
medchain/
├── app.py              # Flask routes, access control, encryption, integrity checks
├── blockchain.py       # Block and Blockchain classes (mining, validation, queries)
├── database.py         # SQLite schema
├── seed_demo.py        # Demo users and sample records
├── screenshots/
│   ├── dashboard-doctor.png
│   └── dashboard-patient.png
├── requirements.txt
├── templates/          # Jinja2 HTML pages
├── static/style.css
├── tests/test_blockchain.py
└── data/               # Auto-created at runtime (git-ignored)
```

## 🚀 Getting Started

```bash
git clone https://github.com/<your-username>/medchain.git
cd medchain
python -m venv venv
venv\Scripts\activate            # Windows  (Linux/Mac: source venv/bin/activate)
pip install -r requirements.txt
python seed_demo.py              # optional demo data
python app.py                    # open http://127.0.0.1:5000
```

Demo logins: `patient1 / demo123` and `doctor1 / demo123`

Run tests: `python -m unittest discover -s tests -v`

## ⚙️ How It Works

1. **Upload:** file → SHA-256 hash → encrypted and saved → `RECORD_ADDED` block mined.
2. **Share:** patient grants access → `ACCESS_GRANTED` block; revoking mines `ACCESS_REVOKED`. Current permissions are derived by replaying these blocks.
3. **View:** permission checked on the chain, file decrypted, hash compared with the on-chain hash, then `RECORD_ACCESSED` is logged.
4. **Validate:** each block stores the previous block's hash, so any edit breaks the chain and is detected.

| Transaction                         | Created when                     |
| ----------------------------------- | -------------------------------- |
| `RECORD_ADDED`                      | A record is uploaded             |
| `ACCESS_GRANTED` / `ACCESS_REVOKED` | Patient shares or removes access |
| `RECORD_ACCESSED`                   | A record is downloaded           |

## 🛡 Tamper Detection Demo

1. Open the **Blockchain** page: "Chain is valid".
2. Stop the app and edit any value in `data/blockchain.json`.
3. Restart and reload: the block turns red and new writes are refused.
4. Flip a byte in any `data/files/*.enc` file: the record shows a red **tampered** badge.

## 📸 Screenshots

![Patient dashboard](screenshots/dashboard-patient.png)
![Doctor dashboard](screenshots/dashboard-doctor.png)

## ⚠️ Limitations and Future Scope

- Single-node chain (no peer network or consensus)
- No CSRF tokens or two-factor login; access is per doctor, not per record
- Future: Ethereum and Solidity smart contracts, IPFS storage, multi-hospital nodes, mobile app

## 📄 License

Educational mini project.
