"""brgoo's original join-only guild protocol with explicit regional routing.

The archived core encrypted reqClan_pb2.MyMessage with AES-CBC and POSTed to
RequestJoinClan. Its legacy engine used the equivalent field-1 protobuf with a
different header profile. This adapter retains those two original profiles;
it does not call the separately supplied guild lookup service. Static routes
are fallbacks, not a guarantee of server assignment or membership.
"""
import re
import ssl

import aiohttp
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from friend_request_api import AES_KEY, AES_IV
import region_routes
import reqClan_pb2

MAX_CLAN_ID = (1 << 63) - 1  # reqClan.proto uses signed int64
MAX_REPLY_BYTES = 65536
DEFAULT_RELEASE = 'OB55'


def parse_clan_id(value):
    if type(value) is int:
        result = value
    elif isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 19:
        result = int(value)
    else:
        raise ValueError('Invalid guild ID')
    if not 1 <= result <= MAX_CLAN_ID:
        raise ValueError('Invalid guild ID')
    return result


def make_payload(clan_id):
    message = reqClan_pb2.MyMessage(field_1=parse_clan_id(clan_id))
    plain = message.SerializeToString()
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(plain, AES.block_size))


def _release(value):
    value = value if isinstance(value, str) else ''
    return value if re.fullmatch(r'OB[0-9]{1,4}', value, flags=re.ASCII) else DEFAULT_RELEASE


def _validate(base_url, token, clan_id, region):
    code = region_routes.normalize_region(region)
    # Prefer the authenticated client route; use the inherited region group
    # only if the authenticated response did not supply a host at all.
    base = (region_routes.client_base(base_url) if base_url else
            region_routes.default_client_base(code))
    target = parse_clan_id(clan_id)
    if (not isinstance(token, str) or not token or len(token) > 16384 or
            not token.isascii() or any(not 33 <= ord(c) <= 126 for c in token)):
        raise ValueError('Invalid guild session')
    return base, token, target, code


def _headers(base, token, region, *, profile='core', release=None):
    version = _release(release)
    if profile == 'core':
        # Same endpoint-specific headers as brgoo nggl_core.join_clan.
        return {'Authorization': 'Bearer '+token, 'X-Unity-Version': '2018.4.11f1',
                'X-GA': 'v1 1', 'ReleaseVersion': version,
                'Content-Type': 'application/octet-stream',
                'Host': base.removeprefix('https://'),
                'Connection': 'Keep-Alive', 'Accept-Encoding': 'gzip'}
    if profile == 'engine':
        # Same transport profile as brgoo br_engine.SendRequestJoinClan.
        return {'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
                'Accept': '*/*', 'Accept-Encoding': 'deflate, gzip',
                'X-Ga-Sv': '1789534056', 'Authorization': 'Bearer '+token,
                'X-Ga': 'v1 1', 'ReleaseVersion': version,
                'Content-Type': 'application/x-www-form-urlencoded',
                'X-Unity-Version': '2018.4.12f1', 'Connection': 'Keep-Alive',
                'Expect': '100-continue', 'X-Region': region}
    raise ValueError('Unknown guild request profile')


async def _read_limited(response):
    chunks = []
    length = 0
    async for chunk in response.content.iter_chunked(8192):
        length += len(chunk)
        if length > MAX_REPLY_BYTES:
            raise ValueError('Guild response too large')
        chunks.append(chunk)
    return b''.join(chunks)


async def send_join(base_url, token, clan_id, region, *, profile='core', release=None):
    """Send one join request only; no lookup and no retries."""
    base, token, target, code = _validate(base_url, token, clan_id, region)
    payload = make_payload(target)
    headers = _headers(base, token, code, profile=profile, release=release)
    context = ssl.create_default_context()
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15),
                                     trust_env=False) as session:
        async with session.post(base+'/RequestJoinClan', data=payload, headers=headers,
                                ssl=context, allow_redirects=False) as response:
            # An HTTP 200 alone does not establish guild acceptance.
            body = await _read_limited(response) if response.status == 200 else b''
            return response.status, body


async def request_join(base_url, token, clan_id, region, *, profile='core', release=None, send=None):
    """Return a sanitized transport result, never a claim of membership."""
    try:
        base, token, target, code = _validate(base_url, token, clan_id, region)
    except (ValueError, TypeError, OverflowError):
        return False, 'invalid guild request details; no request sent'
    try:
        if send is None:
            status, _ = await send_join(base, token, target, code, profile=profile, release=release)
        else:
            status, _ = await send(base, token, target, code)
    except Exception:
        return False, 'request delivery and membership unconfirmed'
    if type(status) is not int or not 100 <= status <= 599:
        return False, 'request delivery and membership unconfirmed'
    if status != 200:
        return False, f'join HTTP {status}; membership unconfirmed'
    return True, 'request sent; membership unconfirmed'
