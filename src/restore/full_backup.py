"""
Full-backup restore mode for iOS 27 (experimental).

BookRestore / sparse-restore are patched on iOS 27, so the only remaining
delivery path for /var/preferences/FeatureFlags/Global.plist is a real
device backup: copy the backup, inject the FeatureFlags rows into the
*copy*, verify the copy, then restore the copy. The master backup is
never modified.

The injected rows deliberately mimic genuine SystemPreferencesDomain
rows (MBFile archive with RelativePath referenced by UID, owner 0/0,
ProtectionClass 4, Digest = SHA1 of the payload, backup-date
timestamps). Rows that do not look like that (inline RelativePath,
owner 501/501, ProtectionClass 3, no Digest) were observed to be
rejected / silently skipped by the iOS backup agent on iOS 27.0.1.

Version 1 supports unencrypted backups only. Encrypted backups are
rejected with a clear error before anything is restored.

This module is stdlib-only at import time; pymobiledevice3 is imported
lazily inside the device functions so the injection/verification logic
can be unit-tested offline.
"""

import hashlib
import plistlib
import shutil
import sqlite3
import struct
from pathlib import Path
from typing import Callable, Optional

DOMAIN = "SystemPreferencesDomain"
DIR_REL = "FeatureFlags"
FILE_REL = "FeatureFlags/Global.plist"

DIR_MODE = 0o40755
FILE_MODE = 0o100644

# The 9 Solarium / Liquid Glass feature flags, matching the existing
# FeatureFlagTweak definitions in src/tweaks/tweak_loader.py.
SOLARIUM_FLAGS = {
    "SwiftUI": ["Solarium"],
    "SpringBoard": ["SolariumElasticHUD"],
    "IconServices": ["EnhancedGlass", "SolariumCornerRadius"],
    "DocumentCamera": ["CaptureLiquidGlass"],
    "Photos": ["SolariumGridMagicPocket"],
    "AppleMediaServices": ["Solarium"],
    "Sharing": ["ShareSheetSolarium"],
    "Mail": ["SolariumSearch"],
}


class FullBackupError(Exception):
    """Raised when the full-backup flow must abort before restoring."""


def file_id(relative_path: str) -> str:
    return hashlib.sha1(f"{DOMAIN}-{relative_path}".encode()).hexdigest()


DIR_ID = file_id(DIR_REL)
FILE_ID = file_id(FILE_REL)


def build_global_plist(flag_plist: Optional[dict] = None) -> bytes:
    """Build the Global.plist payload in code (never shipped as a file).

    With no argument this disables all 9 Solarium flags. A flag_plist
    collected from enabled FeatureFlagTweaks is used as-is.
    """
    if not flag_plist:
        flag_plist = {
            category: {name: {"Enabled": False} for name in names}
            for category, names in SOLARIUM_FLAGS.items()
        }
    return plistlib.dumps(flag_plist, fmt=plistlib.FMT_XML, sort_keys=True)


def _mbfile_archive(relative_path: str, mode: int, size: int, timestamp: int,
                    inode: int, digest: Optional[bytes] = None) -> bytes:
    """NSKeyedArchiver MBFile blob shaped like a genuine backup row."""
    mb = {
        "Birth": timestamp,
        "Flags": 0,
        "GroupID": 0,
        "InodeNumber": inode,
        "LastModified": timestamp,
        "LastStatusChange": timestamp,
        "Mode": mode,
        "ProtectionClass": 4,
        "RelativePath": plistlib.UID(2),
        "Size": size,
        "UserID": 0,
    }
    objects = ["$null", mb, relative_path]
    if digest is not None:
        mb["Digest"] = plistlib.UID(3)
        objects.append(digest)
    mb["$class"] = plistlib.UID(len(objects))
    objects.append({"$classname": "MBFile", "$classes": ["MBFile", "NSObject"]})
    return plistlib.dumps(
        {
            "$version": 100000,
            "$archiver": "NSKeyedArchiver",
            "$top": {"root": plistlib.UID(1)},
            "$objects": objects,
        },
        fmt=plistlib.FMT_BINARY,
    )


def _backup_timestamp(con: sqlite3.Connection) -> int:
    """LastModified of the SystemPreferencesDomain root row (= backup date)."""
    row = con.execute(
        "SELECT file FROM Files WHERE domain = ? AND relativePath = ''",
        (DOMAIN,),
    ).fetchone()
    if row is None:
        raise FullBackupError(
            "Backup tidak punya row root SystemPreferencesDomain; "
            "ini bukan backup iOS yang valid."
        )
    archive = plistlib.loads(row[0])
    for obj in archive["$objects"]:
        if isinstance(obj, dict) and "LastModified" in obj:
            return int(obj["LastModified"])
    raise FullBackupError("Metadata row root SystemPreferencesDomain tidak terbaca.")


def _check_unencrypted(backup_dir: Path) -> None:
    manifest_plist = backup_dir / "Manifest.plist"
    if not manifest_plist.is_file():
        raise FullBackupError("Manifest.plist tidak ditemukan di folder backup.")
    try:
        data = plistlib.loads(manifest_plist.read_bytes())
    except Exception as exc:
        raise FullBackupError(f"Manifest.plist tidak terbaca: {exc}") from exc
    if data.get("IsEncrypted"):
        raise FullBackupError(
            "Backup terenkripsi belum didukung mode full-backup iOS 27. "
            "Matikan enkripsi backup (Encrypt local backup) lalu buat backup baru."
        )


def _update_mbdx(backup_dir: Path, row_count: int) -> None:
    """Make Manifest.mbdx consistent with Manifest.db.

    Existing records are kept; the two FeatureFlags records are appended
    or corrected in place. If the file is missing it is generated from
    Manifest.db (offsets are not used by the restore path).
    """
    mbdx_path = backup_dir / "Manifest.mbdx"
    wanted = {DIR_ID: DIR_MODE, FILE_ID: FILE_MODE}
    records = []  # list of [file_id_hex, offset, mode]
    if mbdx_path.is_file():
        data = mbdx_path.read_bytes()
        if data[:4] != b"mbdx" or (len(data) - 10) % 26 != 0:
            raise FullBackupError("Manifest.mbdx formatnya tidak dikenal; berhenti.")
        count = struct.unpack(">I", data[6:10])[0]
        for i in range(count):
            rec = data[10 + i * 26: 10 + (i + 1) * 26]
            records.append([rec[:20].hex(),
                            struct.unpack(">I", rec[20:24])[0],
                            struct.unpack(">H", rec[24:26])[0]])
    else:
        con = sqlite3.connect(f"file:{backup_dir / 'Manifest.db'}?mode=ro", uri=True)
        try:
            for fid, flags in con.execute("SELECT fileID, flags FROM Files"):
                records.append([fid, 0, DIR_MODE if flags == 2 else FILE_MODE])
        finally:
            con.close()

    by_id = {rec[0]: rec for rec in records}
    for fid, mode in wanted.items():
        if fid in by_id:
            by_id[fid][2] = mode
        else:
            records.append([fid, 0, mode])

    if len(records) != row_count:
        raise FullBackupError(
            f"Jumlah record Manifest.mbdx ({len(records)}) tidak sama dengan "
            f"row Manifest.db ({row_count}); berhenti sebelum restore."
        )

    out = bytearray(b"mbdx" + struct.pack(">HI", 2, len(records)))
    for fid, offset, mode in records:
        out += bytes.fromhex(fid) + struct.pack(">IH", offset, mode)
    mbdx_path.write_bytes(bytes(out))


def inject_feature_flags(backup_dir, payload: Optional[bytes] = None) -> bytes:
    """Inject FeatureFlags/Global.plist into a backup *copy*.

    Existing FeatureFlags rows (e.g. from a previous manual edit) are
    replaced with genuine-style metadata. Returns the payload used.
    """
    backup_dir = Path(backup_dir)
    _check_unencrypted(backup_dir)
    db_path = backup_dir / "Manifest.db"
    if not db_path.is_file():
        raise FullBackupError("Manifest.db tidak ditemukan di folder backup.")
    if payload is None:
        payload = build_global_plist()
    plistlib.loads(payload)  # payload must be a valid plist

    con = sqlite3.connect(db_path)
    try:
        timestamp = _backup_timestamp(con)
        rows = [
            (DIR_ID, DOMAIN, DIR_REL, 2,
             _mbfile_archive(DIR_REL, DIR_MODE, 0, timestamp, 21682)),
            (FILE_ID, DOMAIN, FILE_REL, 1,
             _mbfile_archive(FILE_REL, FILE_MODE, len(payload), timestamp,
                             21683, hashlib.sha1(payload).digest())),
        ]
        con.executemany("INSERT OR REPLACE INTO Files VALUES (?, ?, ?, ?, ?)", rows)
        con.commit()
        row_count = con.execute("SELECT COUNT(*) FROM Files").fetchone()[0]
        integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise FullBackupError(f"Manifest.db integrity check gagal: {integrity}")
    finally:
        con.close()

    dest = backup_dir / FILE_ID[:2] / FILE_ID
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(payload)
    _update_mbdx(backup_dir, row_count)
    return payload


def verify_backup(backup_dir) -> list:
    """Read-only consistency checks. Returns a list of failures (empty = ok)."""
    backup_dir = Path(backup_dir)
    fails = []

    def check(name, ok):
        if not ok:
            fails.append(name)

    for name in ("Manifest.db", "Manifest.plist", "Manifest.mbdx",
                 "Info.plist", "Status.plist"):
        check(f"{name} ada", (backup_dir / name).is_file())

    manifest_plist = backup_dir / "Manifest.plist"
    if manifest_plist.is_file():
        try:
            data = plistlib.loads(manifest_plist.read_bytes())
            check("backup tidak terenkripsi", data.get("IsEncrypted") is False)
        except Exception:
            check("Manifest.plist terbaca", False)

    payload_path = backup_dir / FILE_ID[:2] / FILE_ID
    payload = payload_path.read_bytes() if payload_path.is_file() else b""
    check("payload Global.plist ada", bool(payload))
    if payload:
        try:
            plistlib.loads(payload)
        except Exception:
            check("payload plist valid", False)

    row_count = None
    db_path = backup_dir / "Manifest.db"
    if db_path.is_file():
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            check("Manifest.db integrity",
                  con.execute("PRAGMA integrity_check").fetchone()[0] == "ok")
            row_count = con.execute("SELECT COUNT(*) FROM Files").fetchone()[0]
            rows = {r[1]: r for r in con.execute(
                "SELECT fileID, relativePath, flags, file FROM Files "
                "WHERE domain = ? AND relativePath LIKE 'FeatureFlags%'",
                (DOMAIN,))}
        finally:
            con.close()
        for rel, fid, flags in ((DIR_REL, DIR_ID, 2), (FILE_REL, FILE_ID, 1)):
            row = rows.get(rel)
            check(f"row {rel} ada", row is not None)
            if row is None:
                continue
            check(f"row {rel} fileID+flags", row[0] == fid and row[2] == flags)
            try:
                objects = plistlib.loads(row[3])["$objects"]
                mb = next(o for o in objects
                          if isinstance(o, dict) and "RelativePath" in o)
            except Exception:
                check(f"row {rel} metadata terbaca", False)
                continue
            rp = mb["RelativePath"]
            check(f"row {rel} RelativePath via UID",
                  isinstance(rp, plistlib.UID) and objects[rp.data] == rel)
            check(f"row {rel} owner 0/0 ProtectionClass 4",
                  mb.get("UserID") == 0 and mb.get("GroupID") == 0
                  and mb.get("ProtectionClass") == 4)
            if rel == FILE_REL and payload:
                dg = mb.get("Digest")
                digest = objects[dg.data] if isinstance(dg, plistlib.UID) else None
                check("row Global.plist Size+Digest cocok",
                      mb.get("Size") == len(payload)
                      and digest == hashlib.sha1(payload).digest())

    mbdx_path = backup_dir / "Manifest.mbdx"
    if mbdx_path.is_file():
        data = mbdx_path.read_bytes()
        ok_head = data[:4] == b"mbdx" and (len(data) - 10) % 26 == 0
        check("Manifest.mbdx format terbaca", ok_head)
        if ok_head:
            count = struct.unpack(">I", data[6:10])[0]
            modes = {}
            for i in range(count):
                rec = data[10 + i * 26: 10 + (i + 1) * 26]
                modes[rec[:20].hex()] = struct.unpack(">H", rec[24:26])[0]
            check("record mbdx = row Manifest.db",
                  row_count is not None and count == row_count)
            check("record mbdx FeatureFlags mode 040755",
                  modes.get(DIR_ID) == DIR_MODE)
            check("record mbdx Global.plist mode 0100644",
                  modes.get(FILE_ID) == FILE_MODE)
    return fails


def prepare_working_copy(master_backup, working_dir,
                         payload: Optional[bytes] = None) -> Path:
    """Copy master -> working, inject, verify. Master is never touched.

    Raises FullBackupError (and restores nothing) if verification fails.
    """
    master_backup, working_dir = Path(master_backup), Path(working_dir)
    if not master_backup.is_dir():
        raise FullBackupError(f"Folder backup tidak ditemukan: {master_backup}")
    _check_unencrypted(master_backup)
    if working_dir.exists():
        raise FullBackupError(f"Folder working copy sudah ada: {working_dir}")
    shutil.copytree(master_backup, working_dir)
    inject_feature_flags(working_dir, payload)
    fails = verify_backup(working_dir)
    if fails:
        raise FullBackupError(
            "Verifikasi backup hasil suntikan gagal, restore dibatalkan: "
            + ", ".join(fails)
        )
    return working_dir


def read_injected_payload(backup_dir) -> Optional[bytes]:
    """Payload stored in a backup folder, or None if the row is absent."""
    backup_dir = Path(backup_dir)
    db_path = backup_dir / "Manifest.db"
    if not db_path.is_file():
        return None
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        row = con.execute(
            "SELECT fileID FROM Files WHERE domain = ? AND relativePath = ?",
            (DOMAIN, FILE_REL)).fetchone()
    finally:
        con.close()
    if row is None:
        return None
    payload_path = backup_dir / row[0][:2] / row[0]
    return payload_path.read_bytes() if payload_path.is_file() else None


def solarium_disabled(payload: Optional[bytes]) -> bool:
    """True if a Global.plist payload has all 9 Solarium flags disabled."""
    if not payload:
        return False
    try:
        data = plistlib.loads(payload)
    except Exception:
        return False
    for category, names in SOLARIUM_FLAGS.items():
        for name in names:
            entry = data.get(category, {}).get(name)
            if not isinstance(entry, dict) or entry.get("Enabled") is not False:
                return False
    return True


# ---------------------------------------------------------------------------
# Device flow (pymobiledevice3, imported lazily)
# ---------------------------------------------------------------------------

async def _mobilebackup2(udid: str):
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.mobilebackup2 import Mobilebackup2Service

    lockdown = await create_using_usbmux(serial=udid)
    return lockdown, Mobilebackup2Service(lockdown)


async def backup_device(udid: str, backup_root,
                        progress_callback: Callable = lambda x: None) -> Path:
    """Full backup of the device into backup_root/<udid>. Returns that dir."""
    backup_root = Path(backup_root)
    backup_root.mkdir(parents=True, exist_ok=True)
    lockdown, mb = await _mobilebackup2(udid)
    try:
        will_encrypt = getattr(mb, "get_will_encrypt", None)
        if will_encrypt is not None and await will_encrypt():
            raise FullBackupError(
                "Enkripsi backup di device aktif. Mode full-backup iOS 27 "
                "versi ini hanya mendukung backup tidak terenkripsi; "
                "matikan Encrypt local backup lalu coba lagi."
            )
        async with mb:
            await mb.backup(full=True, backup_directory=str(backup_root),
                            progress_callback=progress_callback)
    finally:
        await lockdown.close()
    device_dir = backup_root / udid
    _check_unencrypted(device_dir)
    return device_dir


async def restore_working_copy(udid: str, working_dir,
                               progress_callback: Callable = lambda x: None) -> None:
    """Restore an injected working copy. Verification must pass first."""
    fails = verify_backup(working_dir)
    if fails:
        raise FullBackupError(
            "Verifikasi gagal, restore dibatalkan: " + ", ".join(fails))
    lockdown, mb = await _mobilebackup2(udid)
    try:
        async with mb:
            await mb.restore(str(working_dir), system=True, reboot=False,
                             copy=False, source=".",
                             progress_callback=progress_callback,
                             skip_apps=False)
    finally:
        await lockdown.close()


async def apply_full_backup(udid: str, work_root, flag_plist: Optional[dict] = None,
                            update_label: Callable = lambda x: None,
                            progress_callback: Callable = lambda x: None) -> dict:
    """One-button iOS 27 flow.

    backup -> copy -> inject -> verify -> restore copy -> re-backup ->
    verify the payload actually landed on the device.
    Returns a result dict; raises FullBackupError before restoring if
    anything is inconsistent.
    """
    work_root = Path(work_root)
    work_root.mkdir(parents=True, exist_ok=True)
    payload = build_global_plist(flag_plist)

    update_label("Membuat full backup device (master, tidak diubah)...")
    master = await backup_device(udid, work_root / "master", progress_callback)

    update_label("Menyalin backup dan menyuntik FeatureFlags...")
    working = prepare_working_copy(master, work_root / "working", payload)

    update_label("Restore salinan hasil suntikan ke device...")
    await restore_working_copy(udid, working, progress_callback)

    update_label("Backup ulang untuk verifikasi hasil...")
    check_dir = await backup_device(udid, work_root / "verify", progress_callback)
    landed = read_injected_payload(check_dir)
    return {
        "master_backup": str(master),
        "working_copy": str(working),
        "payload_landed": solarium_disabled(landed),
        "payload_on_device": landed,
    }
