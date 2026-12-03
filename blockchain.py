"""
blockchain.py - A small, self-contained blockchain used by MedChain.

Every action (record added, access granted/revoked, record accessed) is a
transaction that is mined into its own block using proof-of-work (SHA-256).
Blocks are linked by hash, so changing any old block breaks every block after
it and is detected by validate().
"""
import hashlib
import json
import os
import threading
import time


class ChainError(Exception):
    """Raised when the chain is invalid or cannot accept a transaction."""


class Block:
    def __init__(self, index, timestamp, transactions, previous_hash, nonce=0, hash=""):
        self.index = index
        self.timestamp = timestamp
        self.transactions = transactions
        self.previous_hash = previous_hash
        self.nonce = nonce
        self.hash = hash

    def compute_hash(self):
        payload = json.dumps(
            {
                "index": self.index,
                "timestamp": self.timestamp,
                "transactions": self.transactions,
                "previous_hash": self.previous_hash,
                "nonce": self.nonce,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode()).hexdigest()

    def to_dict(self):
        return dict(self.__dict__)

    @classmethod
    def from_dict(cls, d):
        return cls(**d)


class Blockchain:
    def __init__(self, path, difficulty=3):
        self.path = path
        self.difficulty = difficulty
        self.chain = []
        self.lock = threading.RLock()
        if os.path.exists(path):
            self.reload()
        else:
            self._create_genesis()
            self._save()

    # ---------- persistence ----------
    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump([b.to_dict() for b in self.chain], f, indent=2)
        os.replace(tmp, self.path)

    def reload(self):
        """Re-read the chain from disk (so external tampering is noticed)."""
        with self.lock:
            try:
                with open(self.path) as f:
                    self.chain = [Block.from_dict(d) for d in json.load(f)]
            except (OSError, ValueError, TypeError):
                self.chain = []

    # ---------- mining ----------
    def _mine(self, block):
        prefix = "0" * self.difficulty
        block.nonce = 0
        block.hash = block.compute_hash()
        while not block.hash.startswith(prefix):
            block.nonce += 1
            block.hash = block.compute_hash()
        return block

    def _create_genesis(self):
        tx = {"type": "GENESIS", "message": "MedChain genesis block", "timestamp": time.time()}
        block = Block(0, time.time(), [tx], "0" * 64)
        self._mine(block)
        self.chain = [block]

    def add_transaction(self, tx):
        """Validate the chain, mine one block holding `tx`, and persist it."""
        with self.lock:
            self.reload()
            problems = self.check()
            if problems:
                raise ChainError("Blockchain integrity check failed: " + problems[0][1])
            tx = dict(tx)
            tx["timestamp"] = time.time()
            last = self.chain[-1]
            block = Block(last.index + 1, time.time(), [tx], last.hash)
            self._mine(block)
            self.chain.append(block)
            self._save()
            return block

    # ---------- validation ----------
    def check(self):
        """Return a list of (block_index, problem). Empty list == valid chain."""
        problems = []
        if not self.chain:
            return [(0, "Chain is empty or unreadable")]
        prefix = "0" * self.difficulty
        for i, b in enumerate(self.chain):
            if b.hash != b.compute_hash():
                problems.append((b.index, f"Block {b.index}: contents do not match its hash (data tampered)"))
            elif not b.hash.startswith(prefix):
                problems.append((b.index, f"Block {b.index}: proof-of-work is invalid"))
            if i > 0 and b.previous_hash != self.chain[i - 1].hash:
                problems.append((b.index, f"Block {b.index}: link to previous block is broken"))
        return problems

    def validate(self):
        with self.lock:
            self.reload()
            problems = self.check()
            if problems:
                return False, problems[0][1]
            return True, f"Chain is valid ({len(self.chain)} blocks)"

    # ---------- queries (state is derived from the chain) ----------
    def _txs(self):
        for b in self.chain:
            for tx in b.transactions:
                yield b, tx

    def records_for_patient(self, patient_id):
        out = []
        for b, tx in self._txs():
            if tx.get("type") == "RECORD_ADDED" and tx["patient_id"] == patient_id:
                out.append({**tx, "block_index": b.index, "block_hash": b.hash})
        return out

    def get_record(self, record_id):
        for b, tx in self._txs():
            if tx.get("type") == "RECORD_ADDED" and tx["record_id"] == record_id:
                return {**tx, "block_index": b.index, "block_hash": b.hash}
        return None

    def _access_map(self):
        """Replay grant/revoke events in order -> {patient_id: {doctor_ids}}."""
        acc = {}
        for _, tx in self._txs():
            t = tx.get("type")
            if t == "ACCESS_GRANTED":
                acc.setdefault(tx["patient_id"], set()).add(tx["doctor_id"])
            elif t == "ACCESS_REVOKED":
                acc.setdefault(tx["patient_id"], set()).discard(tx["doctor_id"])
        return acc

    def doctors_with_access(self, patient_id):
        return self._access_map().get(patient_id, set())

    def patients_for_doctor(self, doctor_id):
        return [p for p, docs in self._access_map().items() if doctor_id in docs]

    def has_access(self, patient_id, doctor_id):
        return doctor_id in self.doctors_with_access(patient_id)

    def audit_log(self, patient_id):
        types = {"RECORD_ADDED", "ACCESS_GRANTED", "ACCESS_REVOKED", "RECORD_ACCESSED"}
        return [
            {**tx, "block_index": b.index}
            for b, tx in self._txs()
            if tx.get("type") in types and tx.get("patient_id") == patient_id
        ]
