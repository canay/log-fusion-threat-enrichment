"""Allowlisted, hash-checked reads. No input code is executed or imported."""
from pathlib import Path
from hashlib import sha256
from decimal import Decimal
import json

OUTPUT = Path(__file__).resolve().parents[1]
ROOT = OUTPUT.parents[1]
BASE = '<runs>/matched_coverage_comparison/in/'
BINDING = '<audit-records>/package_b_protocol/eval_inputs/e1_eval_binding.json'
PACKET_HASH = '01C648AEB74434087471BF09B51BC3EEED90E6F94448DBB734B1484C0BEF57B5'
FIXED = {
    BINDING: '7E7E1BCA6D3AC5586123E99E991067C192D0E459F7DFAD3D0D227250155EDC1D',
    BASE+'r3pkg/configs/full_r3_execution_relaunch2.json': '912AD18273F011B342176415CB4AF5C501B385EF9F2C332F4E149B1563845BB0',
    BASE+'corpus/inputs/jobs.json': '50828A5864CBA83E755ED77BC156A67238E1EB51849A90BB35EBD7B442A6A91D',
    BASE+'corpus/private/packet_ledger.json': 'B8C209CA63E7A64DE22F856ADBD18728067F761F7ED872CD24C3361F097B91C5',
    BASE+'corpus/private/session_manifest.json': '87DDF2A5A79A5C701207D3AC7A771D8B8A0EBDD6764C12EC88CB76E2213876B8',
    BASE+'r3analysis/private/decision_rows.json': '5CBDBB6B3CED448F7805985A2EE08BE105A212469EB0EB4446A75E2A16344507',
    BASE+'r3pkg/src/analyze_full_r3.py': 'F8B80421E22D2FD4AE4F31D79945E1BF9B48A7F5DE29A245D65D12F05CDE120F',
    '<audit-records>/package_b_protocol/recount_inputs/psv.sha256': 'F48A885D93E1D4DC335A71C0D49DE43D8B8792BE4968215A6D525CAC3BE12241',
    '<audit-records>/package_b_protocol/recount_inputs/public_tables.sha256': '486FD8CE3D3117F72A2641BA74E2827DD512D7D68DA718FC8756E1ACF09FEA46',
}
MAP_NAMES = ('outputs_sha256', 'decision_files_sha256', 'decision_hash_files', 'logs_sha256')

def digest(data):
    return sha256(data).hexdigest().upper()

def decode(data):
    return json.loads(data.decode('utf-8-sig'), parse_float=Decimal)

class Reader:
    def __init__(self):
        self.records = []
        self.defects = []
        self.cache = {}

    def read(self, path, expected, authority):
        """Called only for P2 names or verified binding/list entries."""
        p = (ROOT / path).resolve()
        if not p.is_relative_to(ROOT) or not expected:
            self.defects.append({'path': path, 'reason': 'missing binding/hash entry', 'authority': authority})
            return None
        try:
            data = p.read_bytes()
        except FileNotFoundError:
            self.defects.append({'path': path, 'reason': 'missing file', 'authority': authority})
            return None
        actual = digest(data)
        ok = actual == expected.upper()
        self.records.append({'path': path, 'sha256': actual, 'expected_sha256': expected.upper(), 'authority': authority, 'verified': ok})
        if not ok:
            self.defects.append({'path': path, 'reason': 'SHA-256 differs', 'authority': authority})
            return None
        self.cache[path] = data
        return data

    def fixed(self, suffix):
        path = suffix if suffix in FIXED else BASE + suffix
        return self.read(path, FIXED[path], 'P2 / lead binding digest')

    def bound(self, entry):
        if not entry or entry.get('missing') or not entry.get('path') or not entry.get('sha256'):
            self.defects.append({'entry': entry, 'reason': 'missing file'})
            return None
        return self.read(entry['path'], entry['sha256'], BINDING)

def manifest_maps(data):
    """The only interface to the input run manifest: discard all other sections.

    JSON parsing is necessary to extract these four maps; no other parsed value
    escapes this function or is inspected, displayed, used, or serialized.
    """
    return {k: v for k, v in decode(data).items() if k in MAP_NAMES}

def hash_list(data):
    result = {}
    for line in data.decode('utf-8-sig').splitlines():
        if line.strip():
            h, p = line.split(None, 1)
            result[p.strip().replace('\\', '/')] = h.upper()
    return result
