"""The supplied BR build's MIDx guest flow, restricted to IND.

The MIDx registration, token, MajorRegister and NewbieChoice protocol are
preserved. Its original third-party activator is disabled and cannot be called;
this path never sends credentials to either third-party generator or activator.
Shared storage, safe parsing and the bounded three-worker scheduler are also
used by the separate, explicitly selected non-IND generator. Static protocol
values may be stale; same-process locks do not coordinate separate app processes.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import stat
import string
import tempfile
import threading
import time
import uuid

import requests
import region_routes
from shared_accounts import append_account, update_account

SOURCE_SHA256 = '9f71227327b02b2eb071300c6a23aed922a0a804c5fc8ce526c83d02cb40bd44'
REGISTER_URL = 'https://100067.connect.garena.com/api/v2/oauth/guest:register'
GAME_BASE = 'https://loginbp.ppmainecoonghj.com/'
MAJOR_REGISTER_URL = GAME_BASE + 'MajorRegister'
NEWBIE_CHOICE_URL = GAME_BASE + 'ChooseNewbieChoice'
MAJOR_LOGIN_URL = GAME_BASE + 'MajorLogin'
GET_LOGIN_URLS = frozenset('https://' + host + '/GetLoginData'
                           for host in region_routes.CLIENT_HOSTS)
# Historical address retained for compatibility/testing only; it is never allowed.
ACTIVATOR_URL = 'https://divan-activator.vercel.app/bind'
SOURCE_APP_ID = 100067
SOURCE_REGISTER_VERSION = '1.132.11'
SOURCE_RELEASE = 'OB55'
SOURCE_LANGUAGE = 'en'
MSDK_USER_AGENT = 'GarenaMSDK/4.0.42(KB2003 ;Android 13;en;HK;app 2.130.1 2019118332;)'
UNITY_USER_AGENT = 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)'
SOURCE_REGIONS = frozenset(('ME', 'IND', 'ID', 'VN', 'TH', 'BD', 'PK', 'TW', 'CIS', 'SAC', 'BR'))
_XOR_KEY = bytes((0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,
                  0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,
                  0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,
                  0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30))
# Statically extracted opaque protocol value from the supplied source, not a
# runtime key or a captured session. Its semantics and server acceptance are
# unverified. No downloaded code is executed to populate it.
_SOURCE_FIELD_22_HEX = (
    '474752450101010062020000a78910bd098e3ff2e4345d59a31db114ea088f37e32e65212ff96621793d9eb78720d0bf2ac9'
    '5176569765247ada5eb01376b3b9931794a4946d76ef8890779f3f2129317e6e1cb2fdcf7b06247cea343b8d4f167eff85a2'
    'e1dfe99b4583a7e1a155dbe7f7f85cff3b223eb77222ec1228f3ee1ef6ce7f8ca24b00a554e497328812f8df74c82d519ae3'
    'e3ceab436eb145e8a517089a7cef6a4efb22214b2a4b19989b74807584afe5e52825e7ac60e19a596a9bf02d961de6a0ed25'
    '15ec6023fdb7684d9464b97b21c527ce61b6bee4ef30d20a1fa33a996952d44d44e44f2f86c768aaf2a7808ad60f91048dca'
    '0207961ba7c2555c48341b30190debc775edb2cee244cf51fca3760ce4388be2db45e80b813b5beb9c784007b7762d7a1e42'
    '8affc8a3a4cd76cbaef648a274297fde33233dccd3f272cb77f39a1affe0365a24954111f768f720e77535af024bea2b2726'
    'c3bac992374755c3deacf09235e6865d456e651680d115a751a797225eaacdf9a513cf104526e1a32e5296e111a33ae581a6'
    '3850837921df8489adfd41ea895b7cf3f5b2e45d538a6e4f032f590ccbb7daf5fa9c50adadee07996614c3f957bda349e6c4'
    '84fdf55970d1943ad7955a76671298b6d98b636b69ebde6bc94dbd93ac3393a6ae230130445b2d744189167854a5617be239'
    '3e7d8fbb5719a1b47541ba466167e3e05a6c244f1301ee2035acf94dffc8adbde747d5cd85e35ead3acc372a59c4220e54bf'
    '63f9d80485f3de2518495c1d0f78c911d2da595911fd2a1989cf17cf3ded5f6c92dea64d675c555c11df92d6c517ca5d0d61'
    'a8962f43f76ec7e87596c8325ebf9ab0f8e6d2eca33c511ceac6980906ebd68c478665591dcecf788ec6ef34cfbe3fcc279c'
    '6147c5bf91cd43cdc9704236'
)
SOURCE_FIELD_22 = bytes.fromhex(_SOURCE_FIELD_22_HEX)
_ALLOWED = (frozenset({('POST', REGISTER_URL)}) |
            frozenset(('POST', 'https://' + host + '/' + path)
                      for host in region_routes.LOGIN_HOSTS
                      for path in ('MajorRegister', 'ChooseNewbieChoice', 'MajorLogin')) |
            frozenset(('POST', url) for url in GET_LOGIN_URLS))


class GuestStageError(RuntimeError):
    """A redacted error: never include a request URL, response body or secret."""
    def __init__(self, stage, detail):
        self.stage, self.detail = stage, detail
        super().__init__(f'{stage}: {detail}')


def _request(session, method, url, stage, timeout, **kwargs):
    if (method, url) not in _ALLOWED:
        raise GuestStageError(stage, 'destination not allowed')
    try:
        response = session.request(method, url, timeout=timeout, verify=True,
                                   allow_redirects=False, **kwargs)
    except requests.exceptions.Timeout:
        raise GuestStageError(stage, 'timeout; outcome may be unknown') from None
    except requests.exceptions.RequestException:
        raise GuestStageError(stage, 'network or TLS error') from None
    except Exception:
        raise GuestStageError(stage, 'request failed') from None
    status = getattr(response, 'status_code', None)
    if type(status) is not int or status != 200:
        detail = f'HTTP {status}' if type(status) is int and 100 <= status <= 599 else 'invalid HTTP response'
        raise GuestStageError(stage, detail)
    return response


def _json(response, stage):
    try:
        value = response.json()
    except Exception:
        raise GuestStageError(stage, 'invalid JSON response') from None
    if not isinstance(value, dict):
        raise GuestStageError(stage, 'invalid JSON response')
    return value


def _credential(value, name, max_length=32768):
    if not isinstance(value, str) or not 0 < len(value) <= max_length:
        raise GuestStageError(name, 'missing or invalid response field')
    if any(ord(c) < 32 or ord(c) == 127 for c in value) or '|' in value:
        raise GuestStageError(name, 'missing or invalid response field')
    return value


def _uid(value, stage):
    if type(value) not in (str, int):
        raise GuestStageError(stage, 'missing or invalid UID')
    value = str(value)
    if not value.isascii() or not value.isdigit() or len(value) > 24 or int(value) <= 0:
        raise GuestStageError(stage, 'missing or invalid UID')
    return value


def new_password():
    # No password prefix is asked for because the existing UI does not have one.
    # Keep passwords unpredictable instead of reusing an encoded fixed suffix.
    return ''.join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(64))


def new_name(prefix):
    prefix = str(prefix or 'vai')[:7]
    digits = f'{secrets.randbelow(99999) + 1:05d}'
    return prefix + digits.translate(str.maketrans('0123456789', '⁰¹²³⁴⁵⁶⁷⁸⁹'))


def register_guest(session, password, secret):
    payload = {'app_id': SOURCE_APP_ID, 'client_type': 2, 'password': password, 'source': 2}
    body = json.dumps(payload, separators=(',', ':'))
    signature = hmac.new(secret.encode('utf-8'), body.encode('utf-8'), hashlib.sha256).hexdigest()
    headers = {'User-Agent': MSDK_USER_AGENT, 'Accept': 'application/json',
               'Content-Type': 'application/json; charset=utf-8', 'Connection': 'Keep-Alive',
               'Accept-Encoding': 'gzip', 'Authorization': f'Signature {signature}'}
    result = _json(_request(session, 'POST', REGISTER_URL, 'Register', 15,
                            data=body, headers=headers), 'Register')
    if type(result.get('code')) is not int or result.get('code') != 0 or not isinstance(result.get('data'), dict):
        raise GuestStageError('Register', 'rejected or invalid registration response')
    return _uid(result['data'].get('uid'), 'Register')


def request_token(engine, tag, uid, password):
    """Use the earlier account generator's token routine for this new guest."""
    device_id = '02-' + str(uuid.uuid4())
    try:
        result = engine.guest_token(tag, uid, device_id, password)
    except Exception as exc:
        # Preserve a rate-limit signal without exposing raw exception text.
        rate_limit = getattr(engine, 'GuestTokenRateLimit', None)
        if rate_limit is not None and isinstance(exc, rate_limit):
            raise GuestStageError('Token', 'HTTP 429') from None
        # The legacy function can embed response data in exception text.
        raise GuestStageError('Token', 'previous generator token grant failed') from None
    if not isinstance(result, dict):
        raise GuestStageError('Token', 'missing or invalid response field')
    access = _credential(result.get('access_token'), 'Token')
    open_id = _credential(result.get('open_id'), 'Token', max_length=1024)
    try:
        platform = int(result.get('platform', result.get('main_active_platform', 4)) or 4)
        if not 0 <= platform <= 255:
            raise ValueError('platform out of range')
    except (TypeError, ValueError, OverflowError):
        raise GuestStageError('Token', 'invalid platform') from None
    return access, open_id, platform


def _varint(value):
    if type(value) is not int or not 0 <= value <= 0xffffffffffffffff:
        raise ValueError('invalid unsigned integer')
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def _field_int(number, value):
    return _varint(number << 3) + _varint(value)


def _field_bytes(number, value):
    if isinstance(value, str):
        value = value.encode('utf-8')
    if not isinstance(value, bytes):
        raise ValueError('invalid length-delimited field')
    return _varint((number << 3) | 2) + _varint(len(value)) + value


def _xor_open_id(open_id):
    raw = open_id.encode('utf-8')
    return bytes(value ^ _XOR_KEY[i % len(_XOR_KEY)] for i, value in enumerate(raw))


def major_register_plain(name, token, open_id, registration_version=SOURCE_REGISTER_VERSION):
    fields = ((1, name), (2, token), (3, open_id), (5, 102000007), (6, 4),
              (7, 1), (13, 1), (14, _xor_open_id(open_id)), (15, SOURCE_LANGUAGE),
              (16, 2), (20, registration_version), (21, 1), (22, SOURCE_FIELD_22))
    return b''.join(_field_int(number, value) if isinstance(value, int)
                    else _field_bytes(number, value) for number, value in fields)


def newbie_choice_plain(account_id):
    return _field_int(1, int(account_id)) + _field_int(2, 1) + _field_int(3, 3)


def _read_varint(data, offset):
    result = 0
    for i in range(10):
        if offset >= len(data):
            raise ValueError('truncated varint')
        byte = data[offset]; offset += 1
        if i == 9 and byte > 1:
            raise ValueError('varint overflow')
        result |= (byte & 127) << (7 * i)
        if byte < 128:
            return result, offset
    raise ValueError('overlong varint')


def _major_account_id(data):
    if not isinstance(data, bytes) or len(data) > 1_000_000:
        raise GuestStageError('MajorRegister', 'invalid response')
    pos, found = 0, None
    try:
        while pos < len(data):
            tag, pos = _read_varint(data, pos)
            number, wire = tag >> 3, tag & 7
            if number == 0:
                raise ValueError('invalid field')
            if wire == 0:
                value, pos = _read_varint(data, pos)
            elif wire in (1, 5):
                size = 8 if wire == 1 else 4
                if pos + size > len(data): raise ValueError('truncated fixed field')
                value = data[pos:pos + size]; pos += size
            elif wire == 2:
                size, pos = _read_varint(data, pos)
                if size > len(data) - pos: raise ValueError('truncated field')
                value = data[pos:pos + size]; pos += size
            else:
                raise ValueError('unsupported wire type')
            if number == 3:
                if found is not None: raise ValueError('duplicate account ID')
                if isinstance(value, bytes): value = value.decode('ascii')
                found = _uid(value, 'MajorRegister')
    except (ValueError, UnicodeDecodeError):
        raise GuestStageError('MajorRegister', 'invalid protobuf response') from None
    if found is None:
        raise GuestStageError('MajorRegister', 'account ID missing')
    return found


def _release(cfg):
    value = cfg.get('latest_release_version') or SOURCE_RELEASE
    value = str(value)
    if not value or len(value) > 24 or not all(c.isalnum() or c in '._-' for c in value):
        return SOURCE_RELEASE
    return value


def _version(cfg):
    # The original optional updater is not executed. Only an explicit
    # registration_version from existing configuration can replace the source
    # fallback; remote_version in this project is a separate login setting.
    value = str(cfg.get('registration_version') or SOURCE_REGISTER_VERSION)
    parts = value.split('.')
    if len(parts) != 3 or any(not p.isascii() or not p.isdigit() or len(p) > 4 for p in parts):
        return SOURCE_REGISTER_VERSION
    return value


def _game_headers(release):
    return {'Host': 'loginbp.ppmainecoonghj.com', 'User-Agent': UNITY_USER_AGENT,
            'Accept': '*/*', 'Accept-Encoding': 'deflate, gzip',
            'X-GA-SV': str(int(time.time())), 'Authorization': 'Bearer', 'X-GA': 'v1 1',
            'ReleaseVersion': release, 'Content-Type': 'application/x-www-form-urlencoded',
            'X-Unity-Version': '2018.4.12f1'}


def _login_endpoint(cfg, path, stage):
    try:
        return region_routes.login_base(cfg.get('server_url') or GAME_BASE) + '/' + path
    except ValueError:
        raise GuestStageError(stage, 'destination not allowed') from None


def major_register(session, engine, name, token, open_id, cfg):
    plain = major_register_plain(name, token, open_id, _version(cfg))
    url = _login_endpoint(cfg, 'MajorRegister', 'MajorRegister')
    headers = _game_headers(_release(cfg))
    headers.pop('Host', None)
    response = _request(session, 'POST', url, 'MajorRegister', 30,
                        data=engine.enc_aes(plain), headers=headers)
    return _major_account_id(response.content)


def newbie_choice(session, engine, account_id, cfg):
    url = _login_endpoint(cfg, 'ChooseNewbieChoice', 'NewbieChoice')
    headers = _game_headers(_release(cfg))
    headers.pop('Host', None)
    _request(session, 'POST', url, 'NewbieChoice', 30,
             data=engine.enc_aes(newbie_choice_plain(account_id)), headers=headers)


def _parse_game_message(body, constructor, valid, stage):
    # Mirror the existing parser's optional framing offsets, but do not trust
    # an arbitrary size, and never log or return the raw response.
    if not isinstance(body, bytes) or len(body) > 1_000_000:
        raise GuestStageError(stage, 'invalid protobuf response')
    offsets = [0] + ([64] if len(body) > 64 else [])
    offsets += [i for i in range(1, min(128, len(body))) if i != 64]
    for offset in offsets:
        try:
            message = constructor()
            message.ParseFromString(body[offset:])
            if valid(message):
                return message
        except Exception:
            pass
    raise GuestStageError(stage, 'invalid protobuf response')


def verified_major_login(session, engine, open_id, token, platform, cfg, region):
    """The baseline generator's optional login, with fixed TLS destinations."""
    selected = str(cfg.get('region') or region).upper()
    body = engine.build_major_login_pb2(open_id, token, platform, cfg['remote_version'],
                                        selected, cfg.get('country_code', 'IN'),
                                        cfg.get('lang', 'en'))
    if selected == 'IND':
        url = engine.major_login_profile.MAJOR_LOGIN_URL
        headers = engine.major_login_profile.major_login_headers()
        timeout = 30
    else:
        url = _login_endpoint(cfg, 'MajorLogin', 'Login')
        headers = _game_headers(cfg['latest_release_version'])
        headers.pop('Host')
        timeout = 20
    response = _request(session, 'POST', url, 'Login', timeout, data=body, headers=headers)
    parsed = _parse_game_message(response.content, engine.MajorLoginResponse,
                                 lambda m: bool(m.token and m.account_id), 'Login')
    advertised = getattr(parsed, 'server_url', '')
    try:
        game_url = region_routes.client_base(advertised) if advertised else ''
    except ValueError:
        raise GuestStageError('Login', 'untrusted client host') from None
    return {'account_id': parsed.account_id, 'jwt': parsed.token,
            'game_url': game_url,
            # Preserve whether the server actually provided a region rather
            # than inferring it from the requested configuration.
            'reported_region': getattr(parsed, 'lock_region', '')}


def verified_get_login_data(session, engine, open_id, token, platform, cfg, jwt,
                            *, game_url='', expected_account_id=None):
    try:
        base = region_routes.client_base(game_url or cfg['client_url'])
    except (ValueError, KeyError):
        raise GuestStageError('LoginData', 'untrusted client host') from None
    body = engine.build_get_login_data_pb2(open_id, token, platform, cfg['remote_version'],
                                            jwt, base, cfg.get('region', 'IND'),
                                            cfg.get('country_code', 'IN'), cfg.get('lang', 'en'))
    headers = _game_headers(cfg['latest_release_version'])
    headers.pop('Host')
    headers['Authorization'] = f'Bearer {jwt}'
    url = base + '/GetLoginData'
    response = _request(session, 'POST', url, 'LoginData', 20, data=body, headers=headers)
    parsed = _parse_game_message(response.content, engine.PorTs_pb2.GetLoginData,
        lambda m: (int(m.AccountUID) == int(expected_account_id) if expected_account_id
                   else bool(m.AccountUID or m.Online_IP_Port)), 'LoginData')
    if parsed.Region:
        try:
            if region_routes.normalize_region(parsed.Region) != region_routes.normalize_region(cfg.get('region', 'IND')):
                raise GuestStageError('LoginData', 'reported region mismatch')
        except ValueError:
            raise GuestStageError('LoginData', 'reported region mismatch') from None


def activate(session, uid, password, region):
    """Legacy API retained only to fail closed: activator use is disabled."""
    raise GuestStageError('Activator', 'disabled')




def _open_private_append(path):
    path = Path(path)
    if path.is_symlink():
        raise OSError('account file must not be a symlink')
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    if hasattr(os, 'O_NONBLOCK'):
        flags |= os.O_NONBLOCK
    fd = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError('account file must be a regular file')
        if hasattr(os, 'fchmod'):
            os.fchmod(fd, 0o600)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _preflight_store():
    # Check append and atomic-update directory permissions *before* registering
    # an account. Disk-full/interrupt races can still occur afterward.
    fd = _open_private_append('accs.txt')
    os.close(fd)
    fd, name = tempfile.mkstemp(prefix='.accs-check-', dir='.')
    os.close(fd)
    os.unlink(name)


def _save_new(uid, password, region):
    path = Path('accs.txt')
    if path.is_symlink():
        raise OSError('account file must not be a symlink')
    append_account({'uid': uid, 'pass': password, 'name': '', 'region': region, 'platform': 4})


_RECOVERY_LOCK = threading.Lock()


def _save_recovery(uid, password, region):
    # Serialize recovery writes between this process's generation workers.
    # A separate compatible record prevents loss if the main store fails after
    # registration. No network stage continues when this fallback is needed.
    with _RECOVERY_LOCK:
        fd = _open_private_append('accs_recovery.txt')
        with os.fdopen(fd, 'a', encoding='utf-8') as f:
            f.write('|'.join((uid, password, '', region, '', '', '', '', '', '4')) + '\n')
            f.flush()
            os.fsync(f.fileno())


def _update(uid, values):
    update_account(uid, values)


def _reported_region(engine, login, requested):
    observed = login.get('reported_region')
    if isinstance(observed, str) and observed.strip():
        try:
            return region_routes.normalize_region(observed), 'login response'
        except ValueError:
            raise GuestStageError('Login', 'unrecognized reported region') from None
    # The existing parser does not verify JWT signatures. A JWT claim is
    # informative only, not independent proof of a region lock.
    claims = engine.decode_jwt_payload(login.get('jwt', ''))
    observed = claims.get('lock_region') if isinstance(claims, dict) else None
    if isinstance(observed, str) and observed.strip():
        try:
            return region_routes.normalize_region(observed), 'unverified token claim'
        except ValueError:
            raise GuestStageError('Login', 'unrecognized reported region') from None
    return requested, ''


def create_one_account(engine, index, total, cfg, custom_name=None, *,
                       session_factory=None, progress_print=None, stop_event=None):
    """Use the archive's MIDx protocol for IND only, without an activator."""
    emit = progress_print if progress_print is not None else print
    if stop_event is not None and stop_event.is_set():
        return None
    tag = engine._tag(index, total)
    try:
        region = region_routes.normalize_region(cfg.get('region') or cfg.get('country_code'))
    except (ValueError, TypeError, AttributeError):
        emit(f'  X [{tag}] FAILED: invalid region', flush=True)
        return None
    if region != 'IND':
        emit(f'  X [{tag}] FAILED: MIDx path is IND-only', flush=True)
        return None
    session = None
    saved = False
    try:
        try:
            _preflight_store()
        except Exception:
            emit(f'  X [{tag}] FAILED: account store is not writable; no guest registered.', flush=True)
            return None
        session = (session_factory or requests.Session)()
        session.trust_env = False
        password = new_password()
        emit(f'  [{tag}] register...', end='', flush=True)
        if stop_event is not None and stop_event.is_set():
            emit(' stopped before registration', flush=True)
            return None
        uid = register_guest(session, password, engine.SECRET)
        try:
            _save_new(uid, password, region)
        except Exception:
            try:
                _save_recovery(uid, password, region)
                emit('  CRITICAL: accs.txt write failed; credentials saved to private accs_recovery.txt.', flush=True)
            except Exception:
                emit('\n  CRITICAL: all storage failed. Copy this sensitive recovery line privately:', flush=True)
                emit('  ' + '|'.join((uid, password, '', region, '', '', '', '', '', '4')), flush=True)
            return None
        saved = True
        emit(f' uid={uid}  token...', end='', flush=True)
        access_token, open_id, platform = request_token(engine, tag, uid, password)
        _update(uid, {'open_id': open_id, 'access_token': access_token, 'platform': platform})
        name = new_name(custom_name)
        emit(f' ok  nick... {name}  majreg...', end='', flush=True)
        account_id = major_register(session, engine, name, access_token, open_id, cfg)
        _update(uid, {'name': name, 'ingame_id': account_id})
        emit(' ok', end='', flush=True)
        rate_limited = False
        try:
            newbie_choice(session, engine, account_id, cfg)
        except GuestStageError as exc:
            rate_limited = exc.detail == 'HTTP 429'
            if rate_limited and stop_event is not None:
                stop_event.set()
            emit(f'  newbie choice unconfirmed ({exc.detail}).', end='', flush=True)
        stored_region, evidence, login_succeeded = region, '', False
        if rate_limited:
            emit('  login... skipped (rate limited)', end='', flush=True)
        else:
            emit('  login...', end='', flush=True)
            try:
                login = verified_major_login(session, engine, open_id, access_token, platform, cfg, region)
                if _uid(login['account_id'], 'Login') != account_id:
                    raise GuestStageError('Login', 'account ID mismatch')
                observed, evidence = _reported_region(engine, login, region)
                # A token claim is not independently verified; never silently
                # reroute credentials or label the account from that claim.
                if evidence == 'login response' and observed != region:
                    raise GuestStageError('Login', 'reported region differs from IND')
                jwt = _credential(login['jwt'], 'Login', max_length=16384)
                game_url = login['game_url'] or region_routes.default_client_base(region)
                _update(uid, {'ingame_id': account_id, 'jwt': jwt, 'region': region,
                              'game_url': game_url})
                login_succeeded = True
                emit(' ok', end='', flush=True)
                if evidence == 'unverified token claim' and observed != region:
                    emit(f'  region claim {observed} unverified.', end='', flush=True)
                emit('  data...', end='', flush=True)
                try:
                    verified_get_login_data(session, engine, open_id, access_token, platform, cfg, jwt,
                                            game_url=game_url, expected_account_id=account_id)
                    emit(' done', end='', flush=True)
                except GuestStageError as exc:
                    if exc.detail == 'HTTP 429' and stop_event is not None:
                        stop_event.set()
                    emit(' not confirmed', end='', flush=True)
            except GuestStageError as exc:
                if exc.detail == 'HTTP 429' and stop_event is not None:
                    stop_event.set()
                emit(f' not confirmed ({exc.detail})', end='', flush=True)
            except Exception:
                emit(' not confirmed', end='', flush=True)
        emit('', flush=True)
        return {'uid': uid, 'pass': password, 'name': name, 'ingame_id': account_id,
                'region': stored_region, 'region_report_source': evidence,
                'activation_reported': False, 'login_succeeded': login_succeeded}
    except GuestStageError as exc:
        if exc.detail == 'HTTP 429' and stop_event is not None:
            stop_event.set()
        suffix = '; guest credentials saved, generation may be incomplete' if saved else (
            '; creation may be unknown' if exc.stage == 'Register' else '')
        emit(f'  X [{tag}] FAILED: {exc}{suffix}', flush=True)
        return None
    except Exception as exc:
        suffix = '; guest credentials saved, generation may be incomplete' if saved else ''
        emit(f'  X [{tag}] FAILED: {type(exc).__name__}{suffix}', flush=True)
        return None
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass




GENERATOR_WORKERS = 3


def generate_accounts_threaded(engine, count, cfg, custom_name=None, *, create_fn=None):
    """Run at most three generation attempts at once, never exceeding count.

    Each attempt makes at most one guest-registration request and owns its
    sessions. Credentials are saved immediately by create_one_account; the
    account store's in-process lock serializes appends and atomic updates.
    An HTTP 429 from any generation stage stops launching further attempts. Already-running
    requests may finish. Output is buffered per attempt and printed as a block.
    """
    if type(count) is not int or count < 1:
        return []
    create_fn = create_one_account if create_fn is None else create_fn
    from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
    import io
    import threading

    stop = threading.Event()
    output_lock = threading.Lock()
    pending = {}
    results = {}
    next_index = 1
    interrupted = False

    def run_attempt(index):
        output = io.StringIO()
        result = None

        def emit(*args, **kwargs):
            print(*args, file=output, **kwargs)

        try:
            result = create_fn(engine, index, count, cfg, custom_name,
                               progress_print=emit, stop_event=stop)
        except Exception as exc:
            # Exceptions can contain credentials or URLs. Never print them.
            emit(f'  X [{index}/{count}] failed: {type(exc).__name__}')
        finally:
            with output_lock:
                text = output.getvalue()
                if text:
                    print(text, end='' if text.endswith('\n') else '\n', flush=True)
                if result and region_routes.normalize_region(cfg.get('region') or cfg.get('country_code')) == 'IND':
                    print(f"  Gen => {result['name']}", flush=True)
        return result

    executor = ThreadPoolExecutor(max_workers=min(GENERATOR_WORKERS, count),
                                  thread_name_prefix='guest')
    try:
        while next_index <= count and len(pending) < GENERATOR_WORKERS and not stop.is_set():
            pending[executor.submit(run_attempt, next_index)] = next_index
            next_index += 1
        while pending:
            done, _ = wait(tuple(pending), return_when=FIRST_COMPLETED)
            for future in done:
                index = pending.pop(future)
                value = future.result()
                if value:
                    results[index] = value
            while next_index <= count and len(pending) < GENERATOR_WORKERS and not stop.is_set():
                pending[executor.submit(run_attempt, next_index)] = next_index
                next_index += 1
    except KeyboardInterrupt:
        interrupted = True
        stop.set()
        for future in pending:
            future.cancel()
        with output_lock:
            print('\n  Stopping: no new attempts; waiting for in-flight requests.', flush=True)
    finally:
        # In-flight attempts must finish saving their issued guest credentials.
        executor.shutdown(wait=True, cancel_futures=True)
    # Interrupted futures may have completed while shutdown waited.
    for future, index in pending.items():
        if future.cancelled():
            continue
        try:
            value = future.result()
        except Exception as exc:
            with output_lock:
                print(f'  X [{index}/{count}] failed: {type(exc).__name__}', flush=True)
        else:
            if value:
                results[index] = value
    if stop.is_set() and not interrupted:
        print('  A generation request returned HTTP 429; stopped starting new attempts.', flush=True)
    return [results[index] for index in sorted(results)]
