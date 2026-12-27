"""Annullamento: un processo figlio lungo viene fermato e l'operazione solleva Cancelled."""
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import cancel


class Annulla(unittest.TestCase):
    def test_kills_child_process(self):
        out = {}

        def work():
            cancel.bind("job-x")
            cancel.clear("job-x")
            t0 = time.time()
            try:
                cancel.run([sys.executable, "-c", "import time; time.sleep(60)"])
                out["r"] = "finito"
            except cancel.Cancelled:
                out["r"] = "annullato"
            out["secs"] = time.time() - t0
        th = threading.Thread(target=work)
        th.start()
        time.sleep(1)
        cancel.request("job-x")
        th.join(15)
        self.assertEqual(out.get("r"), "annullato")
        self.assertLess(out["secs"], 10)
        cancel.clear("job-x")

    def test_check_only_for_bound_job(self):
        cancel.bind("a")
        cancel.request("b")
        cancel.check()  # non solleva: l'annullamento riguarda un'altra analisi
        cancel.clear("b")


if __name__ == "__main__":
    unittest.main()
