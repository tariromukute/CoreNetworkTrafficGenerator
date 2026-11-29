""" End to end over the UE-RAN link: CN-TG (run.py) registers UEs, establishes a PDU session each and
deregisters them against a scripted AMF (tests/amf_stub.py), with one or several UE simulators per gNB,
over each link type (--link pipe, shm), with the gNB's NGAP fast path and without it
(--no-ngap-fastpath).

The uplink NGAP messages of each UE, the User Location Information's time stamp apart, must be the
same with any number of UE simulators per gNB, either link and either NGAP path, and the same as
before the link (705abd9, two pipes of pickled tuples per gNB): REFERENCE is their digest from that
commit's run.py.
Every UE must finish, and the UE simulators' results files must hold every UE once.

With a profile that hands each UE's PDU session to the user plane (5GSMPDUSessionTransmission; the
UEs hold their sessions until CN-TG stops), every session must reach the user plane (the file
provider) with the UPF's tunnel and QoS flow from the PDU Session Resource Setup Request and the
gNB's tunnel, the same with either link and either NGAP path; the uplink NGAP messages must have
SESSION_REFERENCE's digest, taken with --no-ngap-fastpath (pycrate's path).

In a closed loop (--inflight K), at most K UEs of a gNB are in their procedures at once, as the AMF
sees them arrive: a UE that holds its PDU session is done once the gNB has sent its PDU Session
Resource Setup Response; a registration-only UE once it has sent its Registration Complete.

Run from the repository root (needs pysctp, the kernel's SCTP module and what run.py needs; about 15 s
per run):

    python3 -m pytest tests/test_ue_ran_e2e.py
"""
import csv
import glob
import hashlib
import json
import os
import signal
import subprocess
import sys
import time

import pytest
import yaml

sys.path.insert(0, os.path.dirname(__file__))

NUM_UES = 6
FIRST_SUPI = 208950000000031
# The digest of the uplink NGAP messages per UE from 705abd9's run.py, for NUM_UES UEs (with the
# pycrate and CryptoMobile of the perf-max-load image): df42451c... there (and at 16be2c1). The Security
# Mode Complete now carries security header type 4 (TS 24.501 §5.4.2.3), one byte of its Uplink NAS
# Transport per UE (0x02 -> 0x04, offset 13 of the third message), every other byte as before.
REFERENCE = '01e6f36fb9d751863324ab2521c886741887ae4c24b495b4c422951e7f3424b0'
# Registration and a PDU session handed to the user plane, held until CN-TG stops
SESSION_PROCEDURES = ['5GMMRegistrationRequest', '5GSMPDUSessionEstabRequest', '5GSMPDUSessionTransmission']
# The digest of their uplink NGAP messages per UE from 16be2c1's run.py with --no-ngap-fastpath
# (pycrate's path), for NUM_UES UEs: 62cc63d3... there; with the Security Mode Complete's header type
# 4, one byte per UE as above
SESSION_REFERENCE = 'a4503d04481f8b73997bf867e8da28082902bfa2338e875e91ae4f17429089df'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def ue_config(n, procedures=('5GMMRegistrationRequest', '5GSMPDUSessionEstabRequest', '5GMMMODeregistrationRequest')):
    return {'ue_profiles': [{
        'supi': str(FIRST_SUPI), 'mcc': '208', 'mnc': '95', 'count': n,
        'procedures': list(procedures),
        'key': '0C0A34601D4F07677303652C0462535B', 'op': '63bfa50ee6523365ff14c1f45f88737d', 'opType': 'OPC',
        'amf': '8000', 'imei': '356938035643803', 'imeiSv': '0035609204079514',
        'sessions': [{'type': 'IPv4', 'apn': 'default', 'slice': {'sst': 222, 'sd': 123}}],
        'configuredNssai': [{'sst': 222, 'sd': 123}], 'defaultNssai': [{'sst': 222, 'sd': 123}]}]}


def gnb_config(port, folder):
    return {'mcc': '208', 'mnc': '95', 'nci': '0x000000010', 'idLength': 32, 'tac': 0xa000,
            'linkIp': '127.0.0.1', 'ngapIp': '127.0.0.1', 'gtpIp': '127.0.0.1',
            'amfConfigs': [{'address': '127.0.0.1', 'port': port}],
            'slices': [{'sst': 222, 'sd': 123}],
            'userPlane': {'providers': [{'type': 'file', 'path': os.path.join(folder, 'sessions.jsonl')}]}}


def run_cntg(folder, args=(), tree=ROOT, n=NUM_UES, timeout=120, procedures=None):
    """ run.py from tree against an AMFStub until every UE has finished; the stub's records and run.py's
    output """
    from amf_stub import AMFStub
    os.makedirs(folder, exist_ok=True)
    amf = AMFStub().start()
    try:
        with open(os.path.join(folder, 'ue.yaml'), 'w') as f:
            yaml.safe_dump(ue_config(n, procedures) if procedures else ue_config(n), f)
        with open(os.path.join(folder, 'gnb.yaml'), 'w') as f:
            yaml.safe_dump(gnb_config(amf.port, folder), f)
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(
            [p for p in os.environ.get('PYTHONPATH', '').split(os.pathsep) if p and os.path.abspath(p) != ROOT] + [tree]))
        cmd = [sys.executable, '-B', 'run.py', '-u', os.path.join(folder, 'ue.yaml'),
               '-g', os.path.join(folder, 'gnb.yaml'), '-f', folder, '--gnbs', '1', '--no-pin', '-p', '0.2', *args]
        proc = subprocess.run(cmd, cwd=tree, env=env, capture_output=True, text=True, timeout=timeout)
    finally:
        amf.stop()
    return amf, proc


def run_until_sessions(folder, args=(), tree=ROOT, n=NUM_UES, timeout=60):
    """ run.py from tree with SESSION_PROCEDURES against an AMFStub until the user plane has every UE's
    session (the file provider's sessions.jsonl), then stopped as docker stop stops it (SIGTERM); the
    stub, the sessions and run.py's exit status """
    from amf_stub import AMFStub
    os.makedirs(folder, exist_ok=True)
    sessions = os.path.join(folder, 'sessions.jsonl')
    amf = AMFStub().start()
    try:
        with open(os.path.join(folder, 'ue.yaml'), 'w') as f:
            yaml.safe_dump(ue_config(n, SESSION_PROCEDURES), f)
        with open(os.path.join(folder, 'gnb.yaml'), 'w') as f:
            yaml.safe_dump(gnb_config(amf.port, folder), f)
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(
            [p for p in os.environ.get('PYTHONPATH', '').split(os.pathsep) if p and os.path.abspath(p) != ROOT] + [tree]))
        cmd = [sys.executable, '-B', 'run.py', '-u', os.path.join(folder, 'ue.yaml'),
               '-g', os.path.join(folder, 'gnb.yaml'), '-f', folder, '--gnbs', '1', '--no-pin', '-p', '0.2', *args]
        with open(os.path.join(folder, 'run.log'), 'w') as log:
            proc = subprocess.Popen(cmd, cwd=tree, env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.time() + timeout
                while proc.poll() is None and time.time() < deadline:
                    if os.path.exists(sessions):
                        with open(sessions) as f:
                            if sum(1 for _ in f) >= n:
                                break
                    time.sleep(0.2)
                proc.send_signal(signal.SIGTERM)
                proc.wait(30)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
    finally:
        amf.stop()
    with open(sessions) as f:
        rows = [json.loads(line) for line in f]
    return amf, rows, proc.returncode


def digest(records):
    return hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest()


def results_ues(folder):
    """ The UEs in the UE simulators' results files: [(json file, UE), ...] and the csv files' UEs """
    rows = []
    for path in sorted(glob.glob(os.path.join(folder, 'procedure_times_*.json'))):
        with open(path) as f:
            rows += [(os.path.basename(path), ue['UE']) for ue in json.load(f)]
    csv_ues = []
    for path in sorted(glob.glob(os.path.join(folder, 'procedure_times_*.csv'))):
        with open(path) as f:
            reader = csv.reader(f)
            next(reader)
            csv_ues += [row[0] for row in reader]
    return rows, csv_ues


def sctp_available():
    import socket
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP).close()
        return True
    except OSError:
        return False


def shm_available():
    from src.shmlink import supported
    return supported()


@pytest.mark.skipif(not sctp_available(), reason="needs the kernel's SCTP module")
@pytest.mark.parametrize('link', ['pipe', pytest.param('shm', marks=pytest.mark.skipif(
    not shm_available(), reason='ShmLink needs Linux on x86-64'))])
@pytest.mark.parametrize('per_ran', [1, 3])
@pytest.mark.parametrize('ngap', ['--ngap-fastpath', '--no-ngap-fastpath'])
def test_every_ue_finishes_with_the_same_ngap_bytes(tmp_path, per_ran, link, ngap):
    folder = str(tmp_path / f'k{per_ran}-{link}{ngap}')
    amf, proc = run_cntg(folder, ['--ue-procs-per-ran', str(per_ran), '--link', link, ngap])
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    assert not amf.errors
    ues = [f'0/{i}' for i in range(31, 31 + NUM_UES)]
    assert sorted(amf.released) == sorted((0, int(u.split('/')[1])) for u in ues)
    records = amf.records()
    assert sorted(records) == sorted(ues + ['0/setup'])
    # Initial UE Message, Authentication Response, Security Mode Complete, Initial Context Setup
    # Response, Registration Complete, PDU Session Establishment Request, PDU Session Resource Setup
    # Response, Deregistration Request, UE Context Release Complete
    assert all(len(records[u]) == 9 for u in ues)
    assert digest(records) == REFERENCE
    # One pair of results files per UE simulator, every UE in one of them
    names = sorted(os.path.basename(p) for p in glob.glob(os.path.join(folder, 'procedure_times_*')))
    assert names == sorted(f'procedure_times_{j}.{ext}' for j in range(per_ran) for ext in ('csv', 'json'))
    rows, csv_ues = results_ues(folder)
    ue_ids = list(range(31, 31 + NUM_UES))          # the UE column: the SUPI's last ten digits
    assert sorted(ue for _, ue in rows) == ue_ids
    assert sorted(int(ue) for ue in csv_ues) == ue_ids


@pytest.mark.skipif(not sctp_available(), reason="needs the kernel's SCTP module")
@pytest.mark.parametrize('link', ['pipe', pytest.param('shm', marks=pytest.mark.skipif(
    not shm_available(), reason='ShmLink needs Linux on x86-64'))])
@pytest.mark.parametrize('ngap', ['--ngap-fastpath', '--no-ngap-fastpath'])
def test_every_session_reaches_the_user_plane_with_the_same_ngap_bytes(tmp_path, link, ngap):
    folder = str(tmp_path / f'sessions-{link}{ngap}')
    amf, sessions, returncode = run_until_sessions(folder, ['--link', link, ngap])
    with open(os.path.join(folder, 'run.log')) as f:
        log = f.read()
    assert returncode == 0, log[-3000:]
    assert not amf.errors
    ues = list(range(31, 31 + NUM_UES))
    # The AMF stub's tunnel (127.0.0.2, TEID 0x10000 + the RAN UE NGAP ID) and QoS flow (QFI 1), the
    # gNB's (gtpIp, the RAN UE NGAP ID), the UE's address from the PDU Session Establishment Accept
    assert sorted(({k: v for k, v in s.items() if k != 't'} for s in sessions), key=lambda s: s['ran_ue_ngap_id']) == [
        {'supi': str(FIRST_SUPI - 31 + r), 'ue_ip': f'12.1.0.{r}', 'pdu_session_id': 1, 'ul_teid': 0x10000 + r,
         'qfi': 1, 'upf_address': '127.0.0.2', 'dl_teid': r, 'gnb_address': '127.0.0.1', 'ran_ue_ngap_id': r,
         'amf_ue_ngap_id': r + 1000} for r in ues]
    records = amf.records()
    assert sorted(records) == sorted([f'0/{r}' for r in ues] + ['0/setup'])
    # Initial UE Message, Authentication Response, Security Mode Complete, Initial Context Setup
    # Response, Registration Complete, PDU Session Establishment Request, PDU Session Resource Setup
    # Response
    assert all(len(records[f'0/{r}']) == 7 for r in ues)
    assert digest(records) == SESSION_REFERENCE


def max_in_flight(arrivals, started, done):
    """ The most UEs at once between their started and their done message, in the order the AMF
    received them (AMFStub.arrivals) """
    now, most = set(), 0
    for assoc, ran_id, what in arrivals:
        if what == started:
            now.add((assoc, ran_id))
            most = max(most, len(now))
        elif what == done:
            now.discard((assoc, ran_id))
    return most


@pytest.mark.skipif(not sctp_available(), reason="needs the kernel's SCTP module")
@pytest.mark.parametrize('inflight', [1, 2])
def test_the_closed_loop_frees_a_place_once_the_session_is_held(tmp_path, inflight):
    """ --inflight with the profile that holds its PDU session: a UE's place is freed once its PDU Session
    Establishment Accept has come, in the PDU Session Resource Setup Request whose response the gNB
    sends first, and the session is held. The UE timeout is far longer than the run, so no place is freed
    by its expiry (the only way a place was freed before, once per UE timeout) """
    folder = str(tmp_path / f'inflight-{inflight}')
    amf, sessions, returncode = run_until_sessions(folder, ['--inflight', str(inflight), '--ue-timeout', '600'],
                                                   timeout=40)
    with open(os.path.join(folder, 'run.log')) as f:
        log = f.read()
    assert returncode == 0, log[-3000:]
    assert not amf.errors
    assert sorted(s['ran_ue_ngap_id'] for s in sessions) == list(range(31, 31 + NUM_UES)), log[-3000:]
    assert 'did not finish within' not in log
    # the next UE's Initial UE Message comes only after a UE's PDU Session Resource Setup Response
    assert max_in_flight(amf.arrivals, 'initial-ue', 'setup-response') == inflight
    # held: no UE asked to deregister, no UE context released
    assert not [a for a in amf.arrivals if a[2] in ('nas-0x45', 'release-complete')]


@pytest.mark.skipif(not sctp_available(), reason="needs the kernel's SCTP module")
@pytest.mark.parametrize('inflight', [1, 2])
def test_the_closed_loop_of_registrations_is_unchanged(tmp_path, inflight):
    """ --inflight with registration only: a UE's place is freed at the end of its procedures, once it
    has sent its Registration Complete, and CN-TG ends by itself once every UE has registered """
    folder = str(tmp_path / f'registration-inflight-{inflight}')
    amf, proc = run_cntg(folder, ['--inflight', str(inflight), '--ue-timeout', '600'], timeout=60,
                         procedures=['5GMMRegistrationRequest'])
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    assert not amf.errors
    assert 'did not finish within' not in proc.stdout + proc.stderr
    ues = [a[1] for a in amf.arrivals if a[2] == 'nas-0x43']
    assert sorted(ues) == list(range(31, 31 + NUM_UES))
    assert max_in_flight(amf.arrivals, 'initial-ue', 'nas-0x43') == inflight
