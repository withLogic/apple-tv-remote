"""Independently decode the C++ RTI text archive with Python's plistlib."""
import plistlib
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as temp:
    output = Path(temp) / "insert.plist"
    subprocess.run([str(root / "build-host/atv-tests"), str(output)], check=True)
    doc = plistlib.loads(output.read_bytes())
    assert doc["$archiver"] == "RTIKeyedArchiver"
    assert doc["$version"] == 100000
    objects = doc["$objects"]
    operation = objects[doc["$top"]["textOperations"].data]
    kb = objects[operation["keyboardOutput"].data]
    assert objects[kb["insertionText"].data] == "Netflix \u00e9"
    session = objects[operation["targetSessionUUID"].data]
    assert session["NS.uuidbytes"] == bytes(range(16))
    assert objects[operation["$class"].data]["$classname"] == "RTITextOperations"
    print("Independent RTI archive validation passed")
