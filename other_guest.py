"""Non-IND generator adapted from the supplied MASTER GEN source.

The remote generation API is attempted first. If it explicitly says no
account was created, one bounded direct fallback is attempted. As explicitly
selected by the user, completed non-IND results are then submitted to the
source's separate activator, which receives the full UID and password as query
parameters. IND is rejected before any session or third-party request exists.

This is an integration, not wholesale execution of the supplied script: there
are at most three worker attempts, HTTPS verification is enabled, redirects and
automatic retries are disabled, and ambiguous API outcomes do not cause a
second registration. The external services can retain or use credentials.
"""
import json
import threading
import time
import unicodedata

import requests

import genn_guest
import midx_guest as core
import region_routes

SOURCE_SHA256 = '5d1092b712c036c378f1a808c312b37e1437fea35eb343cadadb0bbc25d1b644'
GENERATOR_API = 'https://tesnewmajor1.vercel.app/api/v2/gen'
ACTIVATOR_API = 'https://rg-act-ofc.vercel.app/jxe/act'
MAX_RESPONSE_BYTES = 131072
_ACTIVATION_LOCK = threading.Lock()
_LAST_ACTIVATION_START = 0.0


class ExternalStageError(core.GuestStageError):
    def __init__(self, stage, detail, *, fallback_safe=False, recovery_line=None):
        super().__init__(stage, detail)
        self.fallback_safe = fallback_safe
        self.recovery_line = recovery_line


def _safe_json(response, stage):
    try:
        length = response.headers.get('Content-Length')
        if length is not None and int(length) > MAX_RESPONSE_BYTES:
            raise ValueError('response too large')
        parts, total = [], 0
        for part in response.iter_content(chunk_size=8192):
            total += len(part)
            if total > MAX_RESPONSE_BYTES:
                raise ValueError('response too large')
            parts.append(part)
        obj = json.loads(b''.join(parts))
    except Exception:
        raise ExternalStageError(stage, 'invalid or oversized response; outcome unknown') from None
    if not isinstance(obj, dict):
        raise ExternalStageError(stage, 'invalid response; outcome unknown')
    return obj


def _get(session, url, stage, params, timeout):
    # The allowlist prevents arbitrary URLs and also makes accidental third-party
    # forwarding by an IND call harder. Redirects could leak query credentials.
    if url not in (GENERATOR_API, ACTIVATOR_API):
        raise ExternalStageError(stage, 'destination not allowed')
    try:
        response = session.get(url, params=params, timeout=timeout, verify=True,
                               allow_redirects=False, stream=True)
    except requests.exceptions.Timeout:
        raise ExternalStageError(stage, 'timeout; outcome unknown') from None
    except requests.exceptions.RequestException:
        raise ExternalStageError(stage, 'network or TLS error; outcome unknown') from None
    except Exception:
        raise ExternalStageError(stage, 'request failed; outcome unknown') from None
    status = getattr(response, 'status_code', None)
    if type(status) is not int or not 100 <= status <= 599:
        try:
            response.close()
        except Exception:
            pass
        raise ExternalStageError(stage, 'invalid HTTP response; outcome unknown')
    return response, status


def api_get_one(session, region, prefix):
    """One source-format API call. Never called for IND."""
    region = region_routes.normalize_region(region)
    if region == 'IND':
        raise ExternalStageError('Generator API', 'IND is not allowed')
    # The source calls Russia CIS; the menu uses RU. Other menu regions are
    # passed through as requested; the source does not promise support.
    source_region = 'CIS' if region == 'RU' else region
    params = {'count': 1, 'name': prefix, 'password': genn_guest.PASSWORD_PREFIX,
              'region': source_region}
    response, status = _get(session, GENERATOR_API, 'Generator API', params, 30)
    try:
        if status == 429:
            raise ExternalStageError('Generator API', 'HTTP 429')
        if status != 200:
            # A definite client rejection is treated like the source's API
            # fallback. A timeout, redirect, server error or unknown reply may
            # have created a remote account, so do not create another one.
            safe = 400 <= status < 500 and status not in (408, 429)
            raise ExternalStageError('Generator API', f'HTTP {status}', fallback_safe=safe)
        data = _safe_json(response, 'Generator API')
        accounts = data.get('accounts')
        if data.get('success') is False and not accounts:
            raise ExternalStageError('Generator API', 'reported no account', fallback_safe=True)
        if data.get('success') is not True or not isinstance(accounts, list) or not accounts:
            raise ExternalStageError('Generator API', 'unclear response; outcome unknown')
        if len(accounts) != 1 or not isinstance(accounts[0], dict):
            raise ExternalStageError('Generator API', 'unexpected account count; outcome unknown')
        return accounts[0]
    finally:
        try:
            response.close()
        except Exception:
            pass


def _throttle_activation(stop_event):
    global _LAST_ACTIVATION_START
    with _ACTIVATION_LOCK:
        if stop_event is not None and stop_event.is_set():
            return False
        wait = max(0.0, 1.5 - (time.monotonic() - _LAST_ACTIVATION_START))
        if wait:
            if stop_event is not None:
                if stop_event.wait(wait):
                    return False
            else:
                time.sleep(wait)
        _LAST_ACTIVATION_START = time.monotonic()
        return True


def activate_account(session, uid, password, region, *, stop_event=None):
    """Send a newly produced non-IND credential pair to the chosen activator.

    Query parameters match the supplied source. Never log a URL or raw response.
    A service response is not independent evidence of region binding.
    """
    region = region_routes.normalize_region(region)
    if region == 'IND':
        raise ExternalStageError('Activator', 'IND is not allowed')
    uid = core._uid(uid, 'Activator')
    password = core._credential(password, 'Activator', max_length=1024)
    if not _throttle_activation(stop_event):
        return False, 'skipped after rate limit'
    response, status = _get(session, ACTIVATOR_API, 'Activator',
                            {'uid': uid, 'password': password}, 10)
    try:
        if status == 429:
            if stop_event is not None:
                stop_event.set()
            return False, 'HTTP 429; activation unconfirmed'
        if not 200 <= status < 300:
            return False, f'HTTP {status}; activation unconfirmed'
        try:
            body = _safe_json(response, 'Activator')
        except ExternalStageError:
            return False, 'HTTP success; activation unconfirmed'
        status_text = body.get('status')
        if body.get('success') is True or body.get('activated') is True or (
                isinstance(status_text, str) and status_text.strip().lower() in ('success', 'activated', 'done')):
            return True, 'service reported activation; binding unverified'
        if body.get('success') is False or body.get('activated') is False:
            return False, 'service reported failure; activation unconfirmed'
        return False, 'HTTP success; activation unconfirmed'
    finally:
        try:
            response.close()
        except Exception:
            pass


def _display_name(value, fallback):
    if not isinstance(value, str):
        value = fallback
    value = ''.join(ch for ch in value if ch.isprintable() and
                    not unicodedata.category(ch).startswith('C') and ch != '|')
    return value.strip()[:80] or 'Guest'


def _reported_ind_or_mismatch(engine, account, requested):
    """Conservatively avoid activation on explicit conflicting region claims."""
    candidates = [account.get('region')]
    token = account.get('jwt_token')
    if isinstance(token, str) and token:
        try:
            claims = engine.decode_jwt_payload(token)
            if isinstance(claims, dict):
                candidates.append(claims.get('lock_region'))
        except Exception:
            pass
    for value in candidates:
        if not isinstance(value, str) or not value.strip():
            continue
        try:
            claimed = region_routes.normalize_region(value)
        except ValueError:
            continue
        if claimed != requested:
            return True
    return False


def _persist_api_account(account, region, prefix):
    uid = core._uid(account.get('uid'), 'Generator API')
    password = core._credential(account.get('password'), 'Generator API', max_length=1024)
    # Save the pair before trusting optional fields or contacting the activator.
    try:
        core._save_new(uid, password, region)
    except Exception:
        try:
            core._save_recovery(uid, password, region)
        except Exception:
            line = '|'.join((uid, password, '', region, '', '', '', '', '', '4'))
            raise ExternalStageError('Storage', 'all stores failed', recovery_line=line) from None
        raise ExternalStageError('Storage', 'credentials saved to accs_recovery.txt') from None
    result = {'uid': uid, 'pass': password, 'name': 'Guest', 'ingame_id': '',
              'region': region, 'credentials_saved': True, 'login_succeeded': False,
              'activation_eligible': False, 'source': 'third-party API'}
    try:
        account_id = core._uid(account.get('account_id'), 'Generator API')
    except core.GuestStageError:
        result['account_issue'] = 'account ID missing'
        return result
    name = _display_name(account.get('name'), prefix)
    values = {'name': name, 'ingame_id': account_id}
    token = account.get('jwt_token')
    if isinstance(token, str) and token and len(token) <= 16384 and token.isascii() and all(33 <= ord(c) <= 126 for c in token):
        values['jwt'] = token  # the service supplied it; its signature is not checked
    try:
        core._update(uid, values)
    except Exception:
        result['account_issue'] = 'metadata not saved'
        return result
    result.update(name=name, ingame_id=account_id, activation_eligible=True)
    return result

def create_one_account(engine, index, total, cfg, custom_name=None, *, session_factory=None,
                       progress_print=None, stop_event=None):
    """API first, bounded direct fallback, then the opted-in activator."""
    emit = progress_print if progress_print is not None else print
    if stop_event is not None and stop_event.is_set():
        return None
    tag = engine._tag(index, total)
    try:
        region = region_routes.normalize_region(cfg.get('region') or cfg.get('country_code'))
    except (ValueError, TypeError, AttributeError):
        emit(f'  X [{tag}] FAILED: invalid region', flush=True)
        return None
    if region == 'IND':
        emit(f'  X [{tag}] FAILED: non-IND generator cannot process IND', flush=True)
        return None
    prefix = _display_name(str(custom_name or 'vai')[:7], 'vai')
    try:
        core._preflight_store()
    except Exception:
        emit(f'  X [{tag}] FAILED: account store is not writable; no API call made.', flush=True)
        return None
    factory = session_factory or requests.Session
    session = None
    account = None
    result = None
    try:
        if stop_event is not None and stop_event.is_set():
            return None
        session = factory()
        session.trust_env = False
        try:
            account = api_get_one(session, region, prefix)
        except ExternalStageError as exc:
            if exc.detail == 'HTTP 429' and stop_event is not None:
                stop_event.set()
            if not exc.fallback_safe:
                detail = genn_guest._public_issue(exc)
                emit(f'  X [{tag}] FAILED: generator {detail}; outcome unconfirmed; no automatic fallback.', flush=True)
                return None
            # A definite rejection permits one direct fallback, not repeated API calls.
        else:
            try:
                result = _persist_api_account(account, region, prefix)
            except (ExternalStageError, core.GuestStageError) as exc:
                if getattr(exc, 'recovery_line', None):
                    emit('  CRITICAL: all storage failed. Copy this sensitive recovery line privately:', flush=True)
                    emit('  ' + exc.recovery_line, flush=True)
                elif isinstance(exc, ExternalStageError) and exc.stage == 'Storage':
                    emit('  CRITICAL: credentials saved to accs_recovery.txt; no second account attempted.', flush=True)
                else:
                    emit(f'  X [{tag}] FAILED: invalid generator result; no second account attempted.', flush=True)
                return None
    except Exception:
        # An unexpected API/session outcome is ambiguous; never create a duplicate.
        emit(f'  X [{tag}] FAILED: generator outcome unconfirmed; no automatic fallback.', flush=True)
        return None
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass
    if result is None:
        if stop_event is not None and stop_event.is_set():
            return None
        result = genn_guest.create_one_account(engine, index, total, cfg, custom_name,
            session_factory=session_factory, progress_print=emit, stop_event=stop_event,
            announce=False)
        if not result:
            return None
        result['source'] = 'direct fallback'

    activation_message = ''
    conflict = ((account is not None and _reported_ind_or_mismatch(engine, account, region)) or
                result.get('region') != region or
                (result.get('observed_region') and result['observed_region'] != region) or
                result.get('region_issue'))
    if conflict:
        result['activation_reported'] = False
        activation_message = 'activation skipped (region mismatch)'
    elif not result.get('activation_eligible', True):
        result['activation_reported'] = False
        issue = result.get('account_issue')
        activation_message = 'activation skipped' + (f' ({issue})' if issue else '')
    elif stop_event is not None and stop_event.is_set():
        result['activation_reported'] = False
        activation_message = 'activation skipped (rate limit)'
    else:
        activator = None
        try:
            activator = factory()
            activator.trust_env = False
            result['activation_attempted'] = True
            reported, message = activate_account(activator, result['uid'], result['pass'], region,
                                                 stop_event=stop_event)
            result['activation_reported'] = reported
            if reported:
                activation_message = 'activation reported; binding unverified'
            else:
                status = message.split(';', 1)[0] if message.startswith('HTTP ') else ''
                activation_message = 'activation unconfirmed' + (f' ({status})' if status else '')
        except (ExternalStageError, core.GuestStageError) as exc:
            if exc.detail == 'HTTP 429' and stop_event is not None:
                stop_event.set()
            result['activation_reported'] = False
            status = genn_guest._public_issue(exc)
            activation_message = 'activation unconfirmed' + (f' ({status})' if status != 'unconfirmed' else '')
        except Exception:
            result['activation_reported'] = False
            activation_message = 'activation unconfirmed'
        finally:
            if activator is not None:
                try:
                    activator.close()
                except Exception:
                    pass
    emit(f"  [{tag}] {genn_guest.saved_summary(result)}; {activation_message}.", flush=True)
    return result