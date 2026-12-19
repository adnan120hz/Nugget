"""Offline tests for src/restore/full_backup.py (no device needed).

Run: python3 -m unittest discover -s tests -v
"""
import hashlib
import plistlib
import sqlite3
import struct
import sys
import tempfile
import unittest
from pathlib import Path

# Load by path so the test does not import src.restore.__init__
# (which pulls in pymobiledevice3) -- this module is stdlib-only.
import importlib.util
_spec = importlib.util.spec_from_file_location(
    "full_backup",
    Path(__file__).resolve().parents[1] / "src" / "restore" / "full_backup.py")
fb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fb)

TS = 1796558730


def make_backup(root: Path, encrypted=False, with_mbdx=True,
                foreign_rows=False) -> Path:
    """Minimal unencrypted backup fixture with genuine-style rows."""
    root.mkdir(parents=True)
    (root / "Manifest.plist").write_bytes(plistlib.dumps(
        {"IsEncrypted": encrypted, "Version": "10.0",
         "SystemDomainsVersion": "24.0"}, fmt=plistlib.FMT_BINARY))
    (root / "Info.plist").write_bytes(plistlib.dumps({}))
    (root / "Status.plist").write_bytes(plistlib.dumps(
        {"IsFullBackup": True, "SnapshotState": "finished"}))
    con = sqlite3.connect(root / "Manifest.db")
    con.execute("CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, "
                "relativePath TEXT, flags INTEGER, file BLOB)")
    con.execute("CREATE TABLE Properties (key TEXT PRIMARY KEY, value BLOB)")
    rows = [
        (fb.file_id(""), fb.DOMAIN, "", 2,
         fb._mbfile_archive("", fb.DIR_MODE, 0, TS, 27)),
        (fb.file_id("SystemConfiguration"), fb.DOMAIN, "SystemConfiguration", 2,
         fb._mbfile_archive("SystemConfiguration", fb.DIR_MODE, 0, TS, 21681)),
    ]
    if foreign_rows:
        # The manually-edited shape observed to be rejected on iOS 27:
        # inline RelativePath, owner 501/501, ProtectionClass 3, no Digest.
        def foreign(rel, mode, size):
            mb = {"Birth": TS + 9999, "Flags": 0, "GroupID": 501,
                  "InodeNumber": 28584243, "LastModified": TS + 9999,
                  "LastStatusChange": TS + 9999, "Mode": mode,
                  "ProtectionClass": 3, "RelativePath": rel,
                  "Size": size, "UserID": 501, "$class": plistlib.UID(2)}
            return plistlib.dumps(
                {"$version": 100000, "$archiver": "NSKeyedArchiver",
                 "$top": {"root": plistlib.UID(1)},
                 "$objects": ["$null", mb,
                              {"$classname": "MBFile",
                               "$classes": ["MBFile", "NSObject"]}]},
                fmt=plistlib.FMT_BINARY)
        rows += [
            (fb.DIR_ID, fb.DOMAIN, fb.DIR_REL, 2, foreign(fb.DIR_REL, fb.DIR_MODE, 0)),
            (fb.FILE_ID, fb.DOMAIN, fb.FILE_REL, 1,
             foreign(fb.FILE_REL, fb.FILE_MODE, 2548)),
        ]
    con.executemany("INSERT INTO Files VALUES (?, ?, ?, ?, ?)", rows)
    con.commit()
    con.close()
    if with_mbdx:
        out = bytearray(b"mbdx" + struct.pack(">HI", 2, len(rows)))
        for fid, _d, _r, flags, _f in rows:
            out += bytes.fromhex(fid) + struct.pack(
                ">IH", 0, fb.DIR_MODE if flags == 2 else fb.FILE_MODE)
        (root / "Manifest.mbdx").write_bytes(bytes(out))
    return root


class FullBackupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_payload_has_9_solarium_flags_disabled(self):
        payload = fb.build_global_plist()
        self.assertTrue(fb.solarium_disabled(payload))
        data = plistlib.loads(payload)
        self.assertEqual(sum(len(v) for v in data.values()), 9)

    def test_inject_and_verify(self):
        backup = make_backup(self.base / "backup")
        fb.inject_feature_flags(backup)
        self.assertEqual(fb.verify_backup(backup), [])
        landed = fb.read_injected_payload(backup)
        self.assertTrue(fb.solarium_disabled(landed))

    def test_inject_without_mbdx_generates_it(self):
        backup = make_backup(self.base / "backup", with_mbdx=False)
        fb.inject_feature_flags(backup)
        self.assertEqual(fb.verify_backup(backup), [])

    def test_foreign_rows_are_replaced(self):
        backup = make_backup(self.base / "backup", foreign_rows=True)
        self.assertNotEqual(fb.verify_backup(backup), [])
        fb.inject_feature_flags(backup)
        self.assertEqual(fb.verify_backup(backup), [])

    def test_encrypted_backup_rejected(self):
        backup = make_backup(self.base / "backup", encrypted=True)
        with self.assertRaises(fb.FullBackupError):
            fb.inject_feature_flags(backup)

    def test_prepare_working_copy_leaves_master_untouched(self):
        master = make_backup(self.base / "master")
        before = hashlib.sha256((master / "Manifest.db").read_bytes()).hexdigest()
        working = fb.prepare_working_copy(master, self.base / "working")
        after = hashlib.sha256((master / "Manifest.db").read_bytes()).hexdigest()
        self.assertEqual(before, after)
        self.assertEqual(fb.verify_backup(working), [])
        self.assertIsNone(fb.read_injected_payload(master))

    def test_verify_catches_missing_payload(self):
        backup = make_backup(self.base / "backup")
        fb.inject_feature_flags(backup)
        (backup / fb.FILE_ID[:2] / fb.FILE_ID).unlink()
        self.assertNotEqual(fb.verify_backup(backup), [])


if __name__ == "__main__":
    unittest.main()
