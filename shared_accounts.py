"""Shared, local account-store compatibility layer.

This module only handles local account records. It does not authenticate with
or call any game/provider endpoint.
"""
import json, os, tempfile, threading
from pathlib import Path
import region_routes

_LOCK = threading.RLock()
_FIELDS = ("uid", "pass", "name", "region", "open_id", "access_token", "jwt",
           "ingame_id", "game_url", "platform")

def _clean(value):
    if value is None: return ""
    # Legacy accs.txt is pipe-delimited; prevent malformed records.
    return str(value).replace("|", "_").replace("\n", " ").replace("\r", " ")


def _pipe_record(parts):
    if len(parts) >= 9:
        return dict(zip(_FIELDS, parts + ['4'] * max(0, 10 - len(parts))))
    # A compact guest row used by the user: uid|pass|region||||4.
    # Require this exact unambiguous shape; do not reinterpret arbitrary short
    # or malformed legacy records as credentials.
    if (len(parts) == 7 and parts[0] and parts[1] and parts[3:6] == ['', '', '']
            and parts[6] == '4'):
        try:
            region = region_routes.normalize_region(parts[2])
        except ValueError:
            return None
        return {'uid': parts[0], 'pass': parts[1], 'name': '', 'region': region,
                'open_id': '', 'access_token': '', 'jwt': '', 'ingame_id': '',
                'game_url': '', 'platform': '4'}
    return None


def _normalized_record_region(record):
    region = record.get('region')
    if isinstance(region, str) and region.strip():
        record['region'] = region_routes.normalize_region(region, strict=False)
    return record

def load_accounts(path="accs.txt", *, preserve_slots=False):
    """Load accounts; optionally keep each nonblank row as a squad position.

    In slot-preserving mode duplicate UIDs are retained for later validation,
    and an invalid row becomes None. This prevents a bad row from silently
    moving accounts from one fixed four-person squad into another.
    """
    p = Path(path)
    if not p.exists(): return []
    rows, seen = [], set()
    with _LOCK, p.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            try:
                if line.startswith("{"):
                    rec = json.loads(line)
                else:
                    rec = _pipe_record(line.split("|"))
                    if rec is None:
                        if preserve_slots: rows.append(None)
                        continue
                _normalized_record_region(rec)
                uid = _clean(rec.get("uid"))
                if not uid:
                    if preserve_slots: rows.append(None)
                    continue
                if uid in seen and not preserve_slots: continue
                seen.add(uid)
                rec["uid"] = uid
                rec["ingame_id"] = int(rec.get("ingame_id") or 0)
                rec["platform"] = int(rec.get("platform") or 4)
                rows.append(rec)
            except (ValueError, TypeError, AttributeError, OverflowError, json.JSONDecodeError):
                if preserve_slots: rows.append(None)
    return rows

def append_account(account, path="accs.txt"):
    if not isinstance(account, dict): raise TypeError("account must be a dict")
    uid = _clean(account.get("uid"))
    if not uid: raise ValueError("account uid is required")
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        current = load_accounts(path)
        if any(str(x.get("uid")) == uid for x in current):
            raise ValueError("duplicate account uid")
        values = [_clean(account.get(k, 4 if k == "platform" else "")) for k in _FIELDS]
        with p.open("a", encoding="utf-8") as f:
            f.write("|".join(values) + "\n")
            f.flush(); os.fsync(f.fileno())


def update_account(uid, updates, path="accs.txt"):
    """Update one record atomically, preserving all other lines verbatim."""
    p = Path(path)
    with _LOCK:
        lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
        matches = []
        for idx, line in enumerate(lines):
            raw = line.strip()
            if not raw: continue
            try:
                if raw.startswith('{'):
                    record = json.loads(raw)
                else:
                    record = _pipe_record(raw.split('|'))
                    if record is None: continue
                _normalized_record_region(record)
                if str(record.get('uid', '')) == str(uid): matches.append((idx, record))
            except (ValueError, TypeError, json.JSONDecodeError):
                continue
        if len(matches) != 1: raise ValueError("account uid missing or duplicated")
        idx, record = matches[0]
        record.update({k: v for k, v in updates.items() if k in _FIELDS and k != 'uid'})
        lines[idx] = '|'.join(_clean(record.get(k, 4 if k == 'platform' else '')) for k in _FIELDS) + '\n'
        fd, temp_name = tempfile.mkstemp(prefix='.accs-', dir=str(p.parent), text=True)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.writelines(lines); f.flush(); os.fsync(f.fileno())
            os.replace(temp_name, p)
        finally:
            if os.path.exists(temp_name): os.unlink(temp_name)
