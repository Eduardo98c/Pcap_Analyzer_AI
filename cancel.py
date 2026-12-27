"""Annullamento delle operazioni lunghe (caricamento livelli, strumenti, analisi): un'operazione gira in un thread legato a un'analisi (`bind`);
`request(job)` segna l'annullamento, ferma i processi figli (tshark, worker, Zeek in Docker) e le operazioni sollevano `Cancelled` al primo punto di controllo."""
from __future__ import annotations

import subprocess
import threading
import uuid

_local = threading.local()
_lock = threading.Lock()
_cancelled: set[str] = set()
_procs: dict[str, set] = {}
_containers: dict[str, set] = {}


class Cancelled(Exception):
    """L'utente ha annullato l'operazione."""


def bind(job_id: str | None) -> None:
    _local.job = job_id


def current() -> str | None:
    return getattr(_local, "job", None)


def clear(job_id: str) -> None:
    with _lock:
        _cancelled.discard(job_id)
        _procs.pop(job_id, None)
        _containers.pop(job_id, None)


def is_cancelled(job_id: str | None = None) -> bool:
    job = job_id or current()
    return bool(job) and job in _cancelled


def check() -> None:
    if is_cancelled():
        raise Cancelled("Operazione annullata")


def register(proc) -> None:
    job = current()
    if job:
        with _lock:
            _procs.setdefault(job, set()).add(proc)


def unregister(proc) -> None:
    job = current()
    if job:
        with _lock:
            _procs.get(job, set()).discard(proc)


def container_name() -> str:
    """Nome di un container Docker legato all'analisi in corso, così «annulla» può fermarlo davvero (uccidere il client `docker run` non basta)."""
    name = "pcapan-" + uuid.uuid4().hex[:12]
    job = current()
    if job:
        with _lock:
            _containers.setdefault(job, set()).add(name)
    return name


def request(job_id: str) -> None:
    with _lock:
        _cancelled.add(job_id)
        procs, boxes = list(_procs.get(job_id, ())), list(_containers.get(job_id, ()))
    for p in procs:
        try:
            p.kill()
        except OSError:
            pass
    for name in boxes:
        try:
            subprocess.run(["docker", "kill", name], capture_output=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            pass


def run(cmd: list, **kw) -> subprocess.CompletedProcess:
    """subprocess.run(capture_output, text) che si può annullare: il processo è registrato, e se l'analisi è annullata solleva Cancelled."""
    check()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", **kw)
    register(proc)
    try:
        out, err = proc.communicate()
    finally:
        unregister(proc)
    check()
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
