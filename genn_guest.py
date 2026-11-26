"""Direct guest generation adapted from the user-supplied genn.py (MASTER GEN).

The original file is not imported or executed. Its direct registration, form
OAuth grant, encrypted registration and login payloads, and ChooseRegion
request are adapted here as a non-IND fallback. This module itself contacts
only the game and Garena OAuth endpoints; other_guest invokes the supplied
third-party generator and, by explicit user choice, its separate activator.
TLS verification is enabled, and random IP headers, retries and unlimited
workers are not copied. Live compatibility and region assignment are unverified.
"""
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
import secrets
import uuid

import requests
import midx_guest as core
import region_routes

SOURCE_SHA256 = '5d1092b712c036c378f1a808c312b37e1437fea35eb343cadadb0bbc25d1b644'
REGISTER_URL = 'https://100067.connect.garena.com/api/v2/oauth/guest:register'
FORM_GRANT_URL = 'https://100067.connect.garena.com/oauth/guest/token/grant'
PRIMARY_LOGIN = 'https://loginbp.ppmainecoonghj.com'
ME_TH_LOGIN = 'https://loginbp.common.ggbluefox.com'
SOURCE_VERSION = '2.132.4'
SOURCE_RELEASE = 'OB55'
PASSWORD_PREFIX = 'CREATED_BY_goated_farabi'
SOURCE_FIELD_22 = bytes.fromhex('4747524501010100620200001052aa0d669c6a368f08338060d2ee0690053af84a41edcd3558556ec10f24f46c93ac64ca41a16732c46a2cb071246a79b8929032f9e1b6f4ef331bd53cabf29b09b97349a46e9863c0314e1a0d80819fef8aabf03876b3d037db354a7ccb5c1bce96411fb3753f6f50e44c69c4ed617fa30efb8ffc0517ff2f636739be1f304d999cfd6fd48bf69454199794c3dc88f55a4bdbd66534d5a061359cdfd1fb680cd37918df9fdb3cf7d80067b0a3506c90063cf62b2ccec11e23913a2fd7c4ef091331967bb518a5ad1e551146b90821be800883abadde39d6c80a5d798611466c748f075481806c5842ce45e6bd4e3368ec08fe2ec41ceb880cd86249eb71693f79f0bccf9e590c3fae12519fe08c7a1905d0927690109e0df28574bb14847225db1a59230e6662ed7730e15ff9a6c815cb41b420edeada735a4b03e181037c37c2c850257311df2f07b0a56e759372cbd0268e3f13a292ee4373e38ab5096e0342a5e0d7fec6da2bbc265d74baadd2b24ee4f74862f82c21d6694bac53f8ce80312a30068a6276a641c19b11d0305c6fe2f531ac7de578b29f543697f5c73663e6f23aa15277b6122dcd4d4171e38f9ac0b173f39c58416a16c5c1f4a35acd065ce78f449cf538a249339e763272d458e4ed86c976591a9c066b3a37111e44091eb6b5a795249f3e5145db022a6055f2cc675936391312f688f89627845df222a91156555225be36f9714a0ba50246d0f003bda3c9c1292ab73b4f79635ddd023218eda93a302d79e023404c14396544a930b98ed54771aca7fec10d095587685b473e81a9619764fad9256529dcd6e911f4f4629612287d4ee3ec5389f6ec4ec020b0e2aac017232a9197be9e46239ce690fe5d4872b2e98e651510c971667f3aca8b59f3e9d50e43')
_FIELD22_SHA256 = '4bcc77e98c3165f48410ed1003781c34a4e72820589a2469072253efdffaa9ec'
_ALLOWED = (frozenset({('POST', REGISTER_URL), ('POST', FORM_GRANT_URL)}) |
            frozenset(('POST', 'https://' + host + '/' + path)
                      for host in region_routes.LOGIN_HOSTS
                      for path in ('MajorRegister', 'MajorLogin', 'ChooseRegion')) |
            frozenset(('POST', url) for url in core.GET_LOGIN_URLS))


def _request(session, url, stage, timeout, **kwargs):
    if ('POST', url) not in _ALLOWED:
        raise core.GuestStageError(stage, 'destination not allowed')
    try:
        response = session.request('POST', url, timeout=timeout, verify=True,
                                   allow_redirects=False, **kwargs)
    except requests.exceptions.Timeout:
        raise core.GuestStageError(stage, 'timeout; outcome may be unknown') from None
    except requests.exceptions.RequestException:
        raise core.GuestStageError(stage, 'network or TLS error') from None
    except Exception:
        raise core.GuestStageError(stage, 'request failed') from None
    status = getattr(response, 'status_code', None)
    if type(status) is not int or status != 200:
        detail = f'HTTP {status}' if type(status) is int and 100 <= status <= 599 else 'invalid HTTP response'
        raise core.GuestStageError(stage, detail)
    return response


def _stop_on_rate_limit(exc, stop_event):
    if stop_event is not None and isinstance(exc, core.GuestStageError) and exc.detail == 'HTTP 429':
        stop_event.set()


def new_password():
    # Preserve the source's recognizable prefix, but use 128 random bits rather
    # than its predictable random.choices() and 64-bit hex suffix.
    return PASSWORD_PREFIX + '_' + secrets.token_hex(16).upper()


def new_name(prefix):
    # Retain the old menu's seven-character prefix cap; genn.py adds six digits.
    prefix = str(prefix or 'vai')[:7]
    name = prefix + ''.join(secrets.choice('¹²³⁴⁵⁶⁷⁸⁹0') for _ in range(6))
    return core._credential(name, 'Nickname', max_length=128)


def _source_base(region, version_login_url=None):
    """Use an allowlisted version-service route or the source's one fallback.

    A server route is a compatibility candidate, not proof of account region.
    No alternate-host retries are performed after an ambiguous request.
    """
    region = region_routes.normalize_region(region)
    if region == 'IND':
        raise ValueError('Direct fallback is non-IND only')
    base = version_login_url or (ME_TH_LOGIN if region in ('ME', 'TH') else PRIMARY_LOGIN)
    return region_routes.login_base(base)


def register_guest(session, password, secret):
    body = json.dumps({'app_id': 100067, 'client_type': 2, 'password': password,
                       'source': 2}, separators=(',', ':'))
    sig = hmac.new(secret.encode('utf-8'), body.encode('utf-8'), hashlib.sha256).hexdigest()
    headers = {'User-Agent': core.MSDK_USER_AGENT, 'Connection': 'Keep-Alive',
               'Accept': 'application/json', 'Accept-Encoding': 'gzip',
               'Authorization': 'Signature ' + sig,
               'Content-Type': 'application/json; charset=utf-8'}
    result = core._json(_request(session, REGISTER_URL, 'Register', 15,
                                 headers=headers, data=body), 'Register')
    if ('code' in result and (type(result['code']) is not int or result['code'] != 0)) or not isinstance(result.get('data'), dict):
        raise core.GuestStageError('Register', 'rejected or invalid registration response')
    return core._uid(result['data'].get('uid'), 'Register')


def token_grant(session, engine, uid, password):
    # This is genn.py's form-token path, not the previous DataDome/signed JSON
    # routine. This grant goes to Garena; the caller may then use an activator.
    body = {'uid': uid, 'password': password, 'response_type': 'token',
            'client_type': '2', 'client_secret': engine.SECRET, 'client_id': '100067'}
    headers = {'Content-Type': 'application/x-www-form-urlencoded',
               'User-Agent': core.MSDK_USER_AGENT}
    result = core._json(_request(session, FORM_GRANT_URL, 'Token', 30,
                                 headers=headers, data=body), 'Token')
    open_id = core._credential(result.get('open_id'), 'Token', max_length=1024)
    token = core._credential(result.get('access_token'), 'Token')
    if not open_id.isascii():
        raise core.GuestStageError('Token', 'unsupported open ID encoding')
    try:
        platform = int(result.get('platform', 4) or 4)
    except (ValueError, TypeError, OverflowError):
        raise core.GuestStageError('Token', 'invalid platform') from None
    if platform != 4:
        raise core.GuestStageError('Token', 'unsupported guest platform')
    return open_id, token, platform


def _fields_bytes(fields):
    return b''.join(core._field_int(number, value) if isinstance(value, int)
                    else core._field_bytes(number, value) for number, value in fields)


def major_register_plain(name, token, open_id, region):
    lang = region_routes.REGION_LANG[region_routes.normalize_region(region)]
    fields = ((1, name), (2, token), (3, open_id), (5, 102000007), (6, 4),
              (7, 1), (13, 1), (14, core._xor_open_id(open_id)), (15, lang),
              (16, 2), (20, SOURCE_VERSION), (21, 1), (22, SOURCE_FIELD_22))
    return _fields_bytes(fields)


def _headers(jwt=None):
    headers = core._game_headers(SOURCE_RELEASE)
    headers.pop('Host', None)  # requests sets the actual allowlisted destination
    if jwt is not None:
        headers['Authorization'] = 'Bearer ' + core._credential(jwt, 'Login', max_length=16384)
    return headers


def major_register(session, engine, name, token, open_id, region, *, login_base=None):
    url = _source_base(region, login_base) + '/MajorRegister'
    body = engine.enc_aes(major_register_plain(name, token, open_id, region))
    response = _request(session, url, 'MajorRegister', 30, headers=_headers(), data=body)
    # genn.py ignored this body and got its account id from MajorLogin. Bound
    # the body and check a compatible id if present; an opaque/empty HTTP 200
    # remains unverified, not a claim that the nickname registration succeeded.
    data = response.content
    if not isinstance(data, bytes) or len(data) > 1_000_000:
        raise core.GuestStageError('MajorRegister', 'invalid response')
    try:
        return core._major_account_id(data)
    except core.GuestStageError:
        return None


def major_login_plain(open_id, access_token, region, *, timestamp=None, device_uuid=None):
    """Build genn.py's direct MajorLogin fields without spoofed IP headers.

    A fixed generic device profile is used instead of the source's device/IP
    rotation. The wire-only IP field is 0.0.0.0, not the machine's address.
    """
    code = region_routes.normalize_region(region)
    lang = region_routes.REGION_LANG[code]
    stamp = timestamp or datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    dev_id = device_uuid or str(uuid.uuid4())
    fields = (
        (3, stamp), (4, b'free fire'), (5, 1), (7, SOURCE_VERSION),
        (8, 'Android OS 12 / API-31 (SP1A.210812.016)'), (9, b'Handheld'),
        (10, 'Jio'), (11, 'WIFI'), (12, 1280), (13, 720), (14, b'240'),
        (15, 'ARMv8 VFPv4 NEON VMH | 2200 | 8'), (16, 6000),
        (17, 'Adreno (TM) 618'), (18, 'Adreno (TM) 618|OpenGL ES 3.2'),
        (19, 'Google|' + dev_id), (20, '0.0.0.0'), (21, lang),
        (22, open_id), (23, b'4'), (24, b'Handheld'), (25, 'SM-A525F'),
        # Field 21 is language; field 26 is a regional country-code candidate.
        (26, code), (29, access_token), (30, 1), (41, 'Jio'), (42, 'WIFI'),
        (57, b'1ac4b80ecf0478a44203bf8fac6120f5'), (60, 30000), (61, 30000),
        (62, 2519), (63, 243), (64, 32357), (65, 34308), (66, 32357),
        (67, 34308), (73, 1),
        (74, b'/data/app/~~iw-K-GR3srU7dLE-UxJ4bg==/com.dts.freefiremax-kbPhw3SUYautW0I_oayB_A==/lib/arm'),
        (76, 2),
        (77, b'428775ab8c8845bd341b5357ec61d15e|/data/app/~~iw-K-GR3srU7dLE-UxJ4bg==/com.dts.freefiremax-kbPhw3SUYautW0I_oayB_A==/base.apk'),
        (78, 2), (79, 1), (81, b'32'), (83, b'2019118525'), (85, 3),
        (86, b'OpenGLES3'), (87, 4095), (88, 4), (92, 20000), (93, b'android_max'),
        (94, b'KqsHT2gyPt7vUCc9SCjv2ioi3WEZSEL86ErvXB38suVVK/Z4IVt78ESl/r2S15C1pqu/j6ZmgFL7HbwoFiiVconX08ooKiisQffvEAPCo/C+Lahr'),
        (96, b'{"cur_rate":null,"support_etc2":true}'), (97, 1), (98, 1),
        (99, b'4'), (100, b'4'), (102, b''), (104, 77149), (105, 1),
        (106, b'https://dl.cdn.freefiremobile.com/live/ABHotUpdates/|https://dl-core.cdn.freefiremobile.com/live/ABHotUpdates/|6b2078db9d22dd98f8e9386a39af8462'),
        (107, b'c8e41b7a93f02d56e1a94c7b8203f5d1'),
    )
    return _fields_bytes(fields)


def major_login(session, engine, open_id, token, region, *, login_base=None):
    url = _source_base(region, login_base) + '/MajorLogin'
    body = engine.enc_aes(major_login_plain(open_id, token, region))
    response = _request(session, url, 'Login', 30, headers=_headers(), data=body)
    parsed = core._parse_game_message(response.content, engine.MajorLoginResponse,
                                     lambda m: bool(m.token and m.account_id), 'Login')
    account_id = core._uid(parsed.account_id, 'Login')
    jwt = core._credential(parsed.token, 'Login', max_length=16384)
    advertised = getattr(parsed, 'server_url', '')
    try:
        game_url = region_routes.client_base(advertised) if advertised else ''
    except ValueError:
        raise core.GuestStageError('Login', 'untrusted client host') from None
    return {'account_id': account_id, 'jwt': jwt, 'game_url': game_url,
            'reported_region': getattr(parsed, 'lock_region', '')}


def choose_region(session, engine, region, jwt, *, login_base=None):
    region = region_routes.normalize_region(region)
    url = _source_base(region, login_base) + '/ChooseRegion'
    body = engine.enc_aes(core._field_bytes(1, region))
    _request(session, url, 'ChooseRegion', 30, headers=_headers(jwt), data=body)


def get_login_data(session, engine, open_id, token, platform, cfg, jwt, *, game_url, account_id):
    try:
        base = region_routes.client_base(game_url or cfg['client_url'])
    except (ValueError, KeyError):
        raise core.GuestStageError('LoginData', 'untrusted client host') from None
    body = engine.build_get_login_data_pb2(open_id, token, platform, cfg['remote_version'],
                                          jwt, base, cfg['region'], cfg['country_code'], cfg['lang'])
    response = _request(session, base + '/GetLoginData', 'LoginData', 20,
                        headers=_headers(jwt), data=body)
    parsed = core._parse_game_message(response.content, engine.PorTs_pb2.GetLoginData,
        lambda m: int(m.AccountUID) == int(account_id), 'LoginData')
    if parsed.Region:
        try:
            observed = region_routes.normalize_region(parsed.Region)
        except ValueError:
            raise core.GuestStageError('LoginData', 'reported region mismatch') from None
        if observed != region_routes.normalize_region(cfg['region']):
            raise core.GuestStageError('LoginData', 'reported region mismatch')


def _public_issue(exc):
    # Never print a raw exception or response body.
    detail = exc.detail if isinstance(exc, core.GuestStageError) else ''
    return detail if isinstance(detail, str) and re.fullmatch(r'HTTP [1-5][0-9]{2}', detail) else 'unconfirmed'


def saved_summary(result):
    """Short status that distinguishes saved credentials from a game login."""
    parts = ['Done: credentials saved']
    registration = result.get('registration_issue')
    if registration:
        parts.append('registration ' + registration)
    stage = result.get('failure_stage')
    detail = result.get('failure_detail')
    if stage == 'Token':
        parts.append('token ' + (detail or 'unconfirmed'))
    elif stage == 'Storage':
        parts.append('metadata not saved')
    if result.get('login_succeeded') is True:
        # A parsed MajorLogin response is not proof of GetLoginData or region binding.
        parts.append('MajorLogin response received')
    else:
        login = 'game login unconfirmed'
        if stage == 'Login' and detail and detail != 'unconfirmed':
            login += ' (' + detail + ')'
        parts.append(login)
    return '; '.join(parts)


def create_one_account(engine, index, total, cfg, custom_name=None, *, session_factory=None,
                       progress_print=None, stop_event=None, announce=True):
    """One bounded fallback. Preserve a usable saved result even if login fails."""
    emit = progress_print if progress_print is not None else print
    if stop_event is not None and stop_event.is_set():
        return None
    tag = engine._tag(index, total)
    try:
        region = region_routes.normalize_region(cfg.get('region') or cfg.get('country_code'), default='IND')
        if region not in engine.REGION_LIST or region == 'IND':
            raise ValueError('direct fallback is non-IND only')
        # Validate the destination before creating a guest. The inherited source
        # route is used only when version configuration has not supplied one.
        login_base = _source_base(region, cfg.get('version_login_url'))
        name = new_name(custom_name)
    except (ValueError, TypeError, AttributeError, core.GuestStageError):
        emit(f'  X [{tag}] FAILED: invalid region, name or login route', flush=True)
        return None
    factory = session_factory or requests.Session
    session = None
    result = None
    stage = 'Register'

    def finish():
        if announce and result:
            emit(f"  [{tag}] {saved_summary(result)}.", flush=True)
        return result

    try:
        try:
            core._preflight_store()
        except Exception:
            emit(f'  X [{tag}] FAILED: account store is not writable; no guest registered.', flush=True)
            return None
        session = factory()
        session.trust_env = False
        password = new_password()
        if stop_event is not None and stop_event.is_set():
            return None
        uid = register_guest(session, password, engine.SECRET)
        try:
            core._save_new(uid, password, region)
        except Exception:
            try:
                core._save_recovery(uid, password, region)
                emit('  CRITICAL: accs.txt write failed; credentials saved to accs_recovery.txt.', flush=True)
            except Exception:
                emit('  CRITICAL: all storage failed. Copy this sensitive recovery line privately:', flush=True)
                emit('  ' + '|'.join((uid, password, '', region, '', '', '', '', '', '4')), flush=True)
            return None
        result = {'uid': uid, 'pass': password, 'name': 'Guest', 'ingame_id': '',
                  'region': region, 'credentials_saved': True, 'login_succeeded': False,
                  'activation_reported': False, 'activation_eligible': False}
        stage = 'Token'
        open_id, token, platform = token_grant(session, engine, uid, password)
        stage = 'Storage'
        core._update(uid, {'open_id': open_id, 'access_token': token, 'platform': platform})
        stage = 'MajorRegister'
        registered_id = None
        try:
            registered_id = major_register(session, engine, name, token, open_id, region,
                                           login_base=login_base)
        except core.GuestStageError as exc:
            result['registration_issue'] = _public_issue(exc)
            if exc.detail == 'HTTP 429':
                raise
            # The supplied generator tries MajorLogin after a registration
            # failure; no replacement guest is registered on this path.
        if registered_id:
            stage = 'Storage'
            core._update(uid, {'name': name, 'ingame_id': registered_id})
            result.update(name=name, ingame_id=registered_id)
        elif 'registration_issue' not in result:
            result['registration_issue'] = 'unconfirmed'
        stage = 'Login'
        login = major_login(session, engine, open_id, token, region, login_base=login_base)
        account_id = login['account_id']
        if registered_id and str(account_id) != str(registered_id):
            raise core.GuestStageError('Login', 'account ID mismatch')
        observed, evidence = core._reported_region(engine, login, region)
        stored_region = observed if evidence == 'login response' else region
        stage = 'Storage'
        store = {'name': name if registered_id else '', 'ingame_id': account_id,
                 'jwt': login['jwt'], 'region': stored_region,
                 'game_url': login['game_url'] or engine.build_region_cfg(stored_region)['client_url']}
        core._update(uid, store)
        result.update(name=name if registered_id else 'Guest', ingame_id=account_id,
                      region=stored_region, observed_region=observed,
                      region_report_source=evidence, login_succeeded=True)
        if observed != region:
            result['region_issue'] = 'region mismatch'
            return finish()
        result['activation_eligible'] = True
        rate_limited = False
        if region != 'BR':
            try:
                choose_region(session, engine, region, login['jwt'], login_base=login_base)
            except core.GuestStageError as exc:
                _stop_on_rate_limit(exc, stop_event)
                rate_limited = exc.detail == 'HTTP 429'
            except Exception:
                pass
        if not rate_limited:
            try:
                data_cfg = engine.build_region_cfg(stored_region)
                get_login_data(session, engine, open_id, token, platform, data_cfg, login['jwt'],
                               game_url=login['game_url'], account_id=account_id)
            except core.GuestStageError as exc:
                _stop_on_rate_limit(exc, stop_event)
                if exc.detail == 'reported region mismatch':
                    result['region_issue'] = 'region mismatch'
                    result['activation_eligible'] = False
            except Exception:
                pass
        return finish()
    except core.GuestStageError as exc:
        _stop_on_rate_limit(exc, stop_event)
        if result is not None:
            result['failure_stage'] = stage
            result['failure_detail'] = _public_issue(exc)
            return finish()
        detail = _public_issue(exc)
        emit(f'  X [{tag}] FAILED: guest registration {detail}; outcome unconfirmed.', flush=True)
        return None
    except Exception:
        if result is not None:
            result['failure_stage'] = stage
            result['failure_detail'] = 'unconfirmed'
            return finish()
        emit(f'  X [{tag}] FAILED: guest registration unconfirmed.', flush=True)
        return None
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass

def generate_accounts_threaded(engine, count, cfg, custom_name=None, *, create_fn=None):
    # Reuse the existing three-worker scheduler and synchronized account store.
    return core.generate_accounts_threaded(engine, count, cfg, custom_name,
        create_fn=create_one_account if create_fn is None else create_fn)
