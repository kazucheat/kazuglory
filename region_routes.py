"""Shared region names and conservative game-host routing for BR and CS.

The region label identifies an account's server; it cannot transfer an account
or guarantee that a newly registered guest is bound to that server. The static
routes are inherited defaults, not proof of any region's live endpoint. A
verified MajorLogin response may supply a different allowlisted client host.
No network calls, account reads, tokens or persistent state live here.
"""
from urllib.parse import urlsplit

# Keep the previous menu positions 1–15. ZA is the Africa code observed in a
# public version response; MY/PH remain compatibility choices from old clients.
REGION_LIST = [
    'IND', 'ID', 'TH', 'ME', 'EUROPE', 'VN', 'BD', 'PK', 'TW', 'RU',
    'NA', 'SAC', 'BR', 'SG', 'US', 'ZA', 'MY', 'PH',
]
REGION_LANG = {
    'IND': 'hi', 'ID': 'id', 'TH': 'th', 'ME': 'ar', 'EUROPE': 'fr',
    'VN': 'vi', 'BD': 'bn', 'PK': 'ur', 'TW': 'zh', 'RU': 'ru',
    'NA': 'en', 'SAC': 'es', 'BR': 'pt', 'SG': 'en', 'US': 'en',
    'ZA': 'en', 'MY': 'ms', 'PH': 'en',
}
_ALIASES = {
    'IN': 'IND', 'INDIA': 'IND', 'INDONESIA': 'ID', 'THAILAND': 'TH',
    'MIDDLE EAST': 'ME', 'MENA': 'ME', 'EU': 'EUROPE', 'VIETNAM': 'VN',
    'BANGLADESH': 'BD', 'PAKISTAN': 'PK', 'TAIWAN': 'TW',
    'CIS': 'RU', 'RUSSIA': 'RU', 'NORTH AMERICA': 'NA',
    'SOUTH AMERICA': 'SAC', 'BRAZIL': 'BR', 'BRA': 'BR',
    'SINGAPORE': 'SG', 'USA': 'US', 'UNITED STATES': 'US',
    'SOUTH AFRICA': 'ZA',
    'MALAYSIA': 'MY', 'PHILIPPINES': 'PH',
}
REGION_GROUP = {code: ('IND' if code == 'IND' else
                       'AMERICA' if code in {'BR', 'US', 'NA', 'SAC'} else 'OTHERS')
                for code in REGION_LIST}
REGION_URLS = {
    'IND': {'server': 'https://loginbp.ppmainecoonghj.com/',
            'client': 'https://client.ind.freefiremobile.com/'},
    'AMERICA': {'server': 'https://loginbp.ppmainecoonghj.com/',
                'client': 'https://client.us.freefiremobile.com/'},
    'OTHERS': {'server': 'https://loginbp.ppmainecoonghj.com/',
               'client': 'https://clientbp.ggpolarbear.com/'},
}

# Fixed candidate hosts are permitted only for the appropriate request type;
# adding a name does not assert that it is currently used or available.
# The first three client routes and primary login are inherited from the build.
LOGIN_HOSTS = frozenset({
    'loginbp.ppmainecoonghj.com', 'loginbp.ggpolarbear.com',
    'loginbp.common.ggbluefox.com', 'loginbp.ggblueshark.com',
    'loginbp.ggwhitehawk.com',
})
CLIENT_HOSTS = frozenset({
    'client.ind.freefiremobile.com', 'client.us.freefiremobile.com',
    # Advertised by a TLS-verified MajorLogin for an IND account; its TLS
    # certificate matched the static host used by Garena's India support page.
    # Exact host only: other *.freefireind.in names are not trusted here.
    'clientbp.freefireind.in',
    'game.freefiremobile.com',  # accepted by the pre-existing CS worker
    'clientbp.ggpolarbear.com', 'clientbp.ppmainecoonghj.com',
    'clientbp.ggblueshark.com', 'clientbp.ggwhitehawk.com',
    'clientbp.common.ggbluefox.com',
})


def normalize_region(value, *, default=None, strict=True):
    """Normalize known codes/names; reject unknown codes when strict."""
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is None:
            if strict:
                raise ValueError('Region is required')
            return ''
        value = default
    if not isinstance(value, str):
        raise ValueError('Invalid region')
    key = ' '.join(value.strip().upper().replace('_', ' ').replace('-', ' ').split())
    code = _ALIASES.get(key, key)
    if code in REGION_LIST:
        return code
    if strict:
        # Do not echo an arbitrary account-file value in diagnostics.
        raise ValueError('Unsupported region; choose a listed server code')
    return code


def default_routes(region):
    """Return independent inherited defaults for one recognized region."""
    code = normalize_region(region)
    return dict(REGION_URLS[REGION_GROUP[code]])


def _trusted_base(value, allowed):
    if not isinstance(value, str) or value != value.strip() or not value:
        raise ValueError('Untrusted game API host')
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except (ValueError, TypeError):
        raise ValueError('Untrusted game API host') from None
    if (parsed.scheme.lower() != 'https' or not host or host.lower() not in allowed
            or parsed.username is not None or parsed.password is not None
            or port not in (None, 443) or parsed.path not in ('', '/')
            or parsed.query or parsed.fragment):
        raise ValueError('Untrusted game API host')
    return 'https://' + host.lower()


def login_base(value):
    return _trusted_base(value, LOGIN_HOSTS)


def client_base(value):
    return _trusted_base(value, CLIENT_HOSTS)


def default_client_base(region):
    return client_base(default_routes(region)['client'])

