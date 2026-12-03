import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from blockchain import Blockchain, ChainError


class ChainTests(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "chain.json")
        self.bc = Blockchain(self.path, difficulty=2)

    def test_valid_chain_and_proof_of_work(self):
        self.bc.add_transaction({"type": "ACCESS_GRANTED", "patient_id": 1, "doctor_id": 2})
        self.assertTrue(self.bc.validate()[0])
        self.assertTrue(all(b.hash.startswith("00") for b in self.bc.chain))

    def test_access_replay(self):
        self.bc.add_transaction({"type": "ACCESS_GRANTED", "patient_id": 1, "doctor_id": 2})
        self.assertTrue(self.bc.has_access(1, 2))
        self.bc.add_transaction({"type": "ACCESS_REVOKED", "patient_id": 1, "doctor_id": 2})
        self.assertFalse(self.bc.has_access(1, 2))

    def test_tamper_detected_and_writes_refused(self):
        self.bc.add_transaction({"type": "ACCESS_GRANTED", "patient_id": 1, "doctor_id": 2})
        data = json.load(open(self.path))
        data[1]["transactions"][0]["doctor_id"] = 99
        json.dump(data, open(self.path, "w"))
        self.assertFalse(self.bc.validate()[0])
        with self.assertRaises(ChainError):
            self.bc.add_transaction({"type": "ACCESS_GRANTED", "patient_id": 1, "doctor_id": 3})


if __name__ == "__main__":
    unittest.main()
