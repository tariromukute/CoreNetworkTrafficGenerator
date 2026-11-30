""" The gNBs' associations: run.py connects them back to back, so an AMF that has not yet accepted the earlier
ones can have a full accept queue, and Linux then answers the INIT with an ABORT (connect() fails with
ECONNREFUSED). Open5GS's AMF listens with a backlog of 5: its 8th association of 8 was refused on the testbed.

Run from the repository root (needs pysctp and the kernel's SCTP module):

    python3 -m pytest tests/test_sctp_connect.py
"""
import socket
import threading
import time

import pytest
import sctp

import src.SCTP as SCTP
from src.SCTP import SCTP_NODELAY, SCTPClient


def listener(backlog):
    """An SCTP listener on the loopback that accepts nothing until the caller does."""
    srv = sctp.sctpsocket_tcp(socket.AF_INET)
    srv.bind(("127.0.0.1", 0))
    srv.listen(backlog)
    return srv


def accept_later(srv, after_s, accepted, stop):
    """Accept every association, starting after_s seconds from now, until stop is set."""
    def run():
        time.sleep(after_s)
        srv.settimeout(0.05)
        while not stop.is_set():
            try:
                accepted.append(srv.accept()[0])
            except socket.timeout:
                pass
            except OSError:
                return
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def config(port):
    return {"amfConfigs": [{"address": "127.0.0.1", "port": port}]}


def test_back_to_back_associations_all_connect_when_the_queue_is_full():
    # backlog 1: Linux queues two associations, so the third is refused until the listener accepts
    srv = listener(1)
    accepted, stop = [], threading.Event()
    t = accept_later(srv, 0.2, accepted, stop)
    clients = []
    try:
        for _ in range(4):
            clients.append(SCTPClient(config(srv.getsockname()[1])))
        assert len(clients) == 4
        for c in clients:
            # a retried association is on a new socket with the same options
            assert c._SCTPClient__socket.sock().getsockopt(socket.IPPROTO_SCTP, SCTP_NODELAY) == 1
    finally:
        stop.set()
        t.join()
        for c in clients:
            c._SCTPClient__socket.close()
        for a in accepted:
            a.close()
        srv.close()


def test_a_refused_association_still_fails_after_the_retry_time(monkeypatch):
    monkeypatch.setattr(SCTP, "CONNECT_RETRY_S", 0.3)
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)   # a free port: no SCTP listener on it
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    t0 = time.monotonic()
    with pytest.raises(ConnectionRefusedError):
        SCTPClient(config(port))
    assert 0.2 <= time.monotonic() - t0 < 1.0
