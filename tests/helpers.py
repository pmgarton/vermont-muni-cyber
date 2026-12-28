"""Shared pieces for the tests. Run from the project root:

    python -m unittest discover -s tests -t .

The tests use small made-up records. Those that need the saved feed samples in
data/samples/ (not in the repository) are skipped when the files are missing.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "prototype"))
SAMPLES = os.path.join(ROOT, "data", "samples")

import feeds  # noqa: E402


def sample(name):
    return os.path.join(SAMPLES, name)


def have_samples(*names):
    return all(os.path.exists(sample(name)) for name in names)


def record(source, cve_id, **values):
    """One made-up advisory record with every field present."""
    made = {field: "" for field in feeds.FIELDS}
    made.update(source=source, cve_id=cve_id, exploited="0")
    made.update(values)
    return made


def kev(cve_id, vendor="Mitel", product="MiCollab", date="2026-12-20", **values):
    base = dict(title=f"{vendor} {product} flaw", vendor=vendor, product=product, description="A flaw.",
                exploited="1", date_published=date, due_date="2027-01-05", ransomware_use="Unknown",
                required_action="Patch.", source_url="https://example.org/kev")
    base.update(values)
    return record("cisa_kev", cve_id, **base)


def msrc(cve_id, title, product="Windows", date="2026-12-08", release="2026-Dec", **values):
    base = dict(title=title, vendor="Microsoft", product=product, severity="Critical", date_published=date,
                source_release=release, customer_action="Yes", cvss_base="8.8")
    base.update(values)
    return record("msrc", cve_id, **base)
