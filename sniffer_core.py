"""sniffer_core.py v3
Path templating, endpoint normalisation (query noise, GraphQL, JSON-RPC), mergeable schema accumulator
(with map<str, V> support in S.map_val), JSON Schema Draft-7 export, drift detection.
"""
from __future__ import annotations

import re
import json
import hashlib
from collections import Counter
from urllib.parse import urlsplit, parse_qsl, unquote

# ============================================================================
# 1) PATH TEMPLATING
# ============================================================================
VERSION = re.compile(r'^(v\d+(\.\d+)*|\d{4}-\d{2}-\d{2})$', re.I)
PROTECT = {'api', 'rest', 'graphql', 'gql', 'public', 'private', 'internal', 'static', 'data', '_next'}
UUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
HEX = re.compile(r'^[0-9a-f]{16,}$', re.I)
ULID = re.compile(r'^[0-9A-HJKMNP-TV-Z]{26}$')
INT = re.compile(r'^\d+$')


def strong_kind(s):
    """Evidence from ONE sample is enough to call this segment a parameter."""
    if VERSION.match(s) or s.lower() in PROTECT:
        return None
    if UUID.match(s):
        return 'uuid'
    if HEX.match(s) or ULID.match(s):
        return 'hex'
    if INT.match(s) and len(s) >= 4:
        return 'int'
    if re.search(r'\d{4,}', s):          # slug-with-id, e.g. nike-air-max-i.123456.7890123
        return 'slugid'
    return None


class N:
    """Trie node. kids: segment -> N, n: hit count, shape: response-shape set of terminal endpoints."""
    def __init__(s):
        s.kids = {}
        s.n = 0
        s.shape = set()


def insert(root, segs, shape):
    cur = root
    for s in segs:
        k = '{id}' if strong_kind(s) else s
        cur = cur.kids.setdefault(k, N())
        cur.n += 1
    cur.shape |= shape


def merge(a, b):
    a.n += b.n
    a.shape |= b.shape
    for k, v in b.kids.items():
        if k in a.kids:
            merge(a.kids[k], v)
        else:
            a.kids[k] = v
    return a


def jac(a, b):
    u = a | b
    return len(a & b) / len(u) if u else 0.0


def sigs(node, rel=()):
    """relative sub-path -> union of response shapes of terminal endpoints below this node."""
    out = {}
    if node.shape:
        out[rel] = set(node.shape)
    for k, c in node.kids.items():
        for r, sh in sigs(c, rel + (k,)).items():
            out.setdefault(r, set()).update(sh)
    return out


def similar(x, y):
    """Siblings are the SAME resource only if what lives under them returns the same shapes.
    Key-set overlap alone is not enough (/u/{id}, /page/{id}, /shop/{id} all look alike)."""
    sx, sy = sigs(x), sigs(y)
    if not set(sx) & set(sy):
        return False                      # no shared evidence -> stay literal (conservative)
    allk = set(sx) | set(sy)
    return sum(jac(sx.get(k, set()), sy.get(k, set())) for k in allk) / len(allk) >= 0.6


def fold(node, keys, min_fanout):
    tgt = node.kids.setdefault('{id}', N())
    for k in keys:
        merge(tgt, node.kids.pop(k))
    collapse(tgt, min_fanout)


def collapse(node, min_fanout=3):
    for c in list(node.kids.values()):
        collapse(c, min_fanout)
    lits = [k for k in node.kids
            if k != '{id}' and not VERSION.match(k) and k.lower() not in PROTECT]
    if len(lits) >= 2 and all(INT.match(k) for k in lits):      # weak ints: /page/1 /page/2
        return fold(node, lits, min_fanout)
    if len(lits) < min_fanout:
        return
    clusters = []
    for k in lits:
        for cl in clusters:
            if similar(node.kids[cl[0]], node.kids[k]):
                cl.append(k)
                break
        else:
            clusters.append([k])
    for cl in clusters:
        if len(cl) >= min_fanout:
            fold(node, cl, min_fanout)


def template(root, segs):
    """Map raw segments onto the learned trie. Off-trie segments are KEPT (never truncated):
    once we leave the trie, every remaining segment is emitted as-is ('{id}' if it is a strong id)."""
    cur, out = root, []
    for s in segs:
        if cur is not None and s in cur.kids:
            out.append(s)
            cur = cur.kids[s]
        elif cur is not None and '{id}' in cur.kids:
            out.append('{id}')
            cur = cur.kids['{id}']
        else:
            out.append('{id}' if strong_kind(s) else s)
            cur = None
    return out


# ---- English singularisation (small, rule-based, with exceptions that matter for API names)
_IRREG = {'people': 'person', 'children': 'child', 'men': 'man', 'women': 'woman', 'indices': 'index',
          'analyses': 'analysis', 'caches': 'cache', 'feet': 'foot', 'mice': 'mouse',
          'criteria': 'criterion', 'aliases': 'alias'}
_KEEP = {'news', 'series', 'species', 'canvas', 'atlas', 'alias', 'bias', 'lens', 'gas',
         'access', 'chassis', 'data', 'media'}
_IE = {'movies', 'cookies', 'selfies', 'zombies', 'rookies', 'brownies', 'smoothies', 'hoodies', 'pies', 'ties'}
_USE_S = {'causes', 'houses', 'clauses', 'uses', 'pauses', 'excuses', 'accuses', 'fuses',
          'abuses', 'refuses', 'spouses', 'blouses'}


def singular(w):
    lw = w.lower()
    if lw in _IRREG:
        return _IRREG[lw]
    if lw in _KEEP or lw.endswith(('ss', 'us', 'is')):            # status, address, process, bonus, analysis
        return w
    if lw in _IE:
        return w[:-1]
    if lw.endswith('ies') and len(w) > 4:                          # categories -> category
        return w[:-3] + 'y'
    if lw.endswith('zzes'):                                        # quizzes -> quiz
        return w[:-3]
    if lw.endswith(('sses', 'xes', 'ches', 'shes')):               # addresses, boxes, batches, wishes
        return w[:-2]
    if lw.endswith('uses') and lw not in _USE_S:                   # statuses, buses  (but causes -> cause)
        return w[:-2]
    if lw.endswith('s') and len(w) > 1:                            # databases, responses, sizes, users
        return w[:-1]
    return w


def _param_base(prev):
    w = re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', prev)               # camelCase -> camel_case
    w = re.sub(r'[^0-9A-Za-z]+', '_', w).strip('_').lower() or 'x'
    parts = w.split('_')
    parts[-1] = singular(parts[-1])
    return '_'.join(parts)


def name_params(tpl):
    out, seen = [], Counter()
    for i, s in enumerate(tpl):
        if s == '{id}':
            prev = next((t for t in reversed(tpl[:i]) if not t.startswith('{')), 'x')
            base = _param_base(prev) + '_id'
            seen[base] += 1
            out.append('{%s%s}' % (base, '' if seen[base] == 1 else seen[base]))
        else:
            out.append(s)
    return '/' + '/'.join(out)


# ============================================================================
# 1b) ENDPOINT NORMALISATION (query noise, GraphQL, JSON-RPC)
# ============================================================================
JUNK_Q = re.compile(r'^(_|_t|_ts|_r|_dc|_ga|_gl|_hsenc|_hsmi|ts|timestamp|nocache|no_cache|cachebust|cache_bust|'
                    r'cb|rnd|rand|random|nonce|utm_[a-z0-9_]+|fbclid|gclid|dclid|msclkid|yclid|igshid|'
                    r'mc_cid|mc_eid|ref_src|ref_url|spm)$', re.I)
SIGN_Q = re.compile(r'^(x-bogus|a_bogus|mstoken|verifyfp|s_v_web_id|_signature|signature|sign|_sign|sig)$', re.I)
GQL_PATH = re.compile(r'(^|/)(graphql|gql)(/|$)', re.I)
_OP_RX = re.compile(r'^\s*(?:#[^\n]*\n\s*)*(query|mutation|subscription)\b\s*([A-Za-z_]\w*)?', re.I)
_RPC_SAFE = re.compile(r'(^|[._/-])(get|list|read|search|query|fetch|find|describe|count)', re.I)
_GQL_Q = ('query', 'operationName', 'variables', 'extensions')


def _json_or_none(body):
    if body is None:
        return None
    if isinstance(body, (dict, list)):
        return body
    try:
        return json.loads(body)
    except Exception:
        return None


def _persisted(d):
    ext = d.get('extensions')
    pq = ext.get('persistedQuery') if isinstance(ext, dict) else None
    return pq if isinstance(pq, dict) else None


def _looks_gql(d, on_gql_path):
    """Conservative: {"query": "shoes"} on /api/search must NOT be mistaken for GraphQL."""
    if not isinstance(d, dict):
        return False
    q = d.get('query')
    if _persisted(d) or d.get('operationName'):
        return True
    if isinstance(q, str):
        if _OP_RX.match(q) and '{' in q:
            return True
        if on_gql_path and q.lstrip().startswith('{'):
            return True
    return on_gql_path and 'query' in d


def _gql_one(d):
    """-> (operation_name, kind) for one GraphQL request object."""
    q = d.get('query') if isinstance(d.get('query'), str) else ''
    m = _OP_RX.match(q) if q else None
    if m:
        kind_ = m.group(1).lower()
    else:
        kind_ = 'query' if q.lstrip().startswith('{') else None
    op = d.get('operationName') or (m.group(2) if m and m.group(2) else None)
    if not op:
        pq = _persisted(d)
        h = pq.get('sha256Hash') if pq else None
        if isinstance(h, str) and h:
            op = 'pq_' + h[:10]
        elif q:
            op = 'anon_' + hashlib.sha1(re.sub(r'\s+', ' ', q).encode()).hexdigest()[:8]
    return op, kind_


def endpoint_info(method, url, req_body=None):
    """Rich result used by the compiler. key examples:
         'GET /api/orders/{id}/items'   'POST /graphql#GetUser'   'POST /rpc#rpc:user.get'
       safe=False for anything that may mutate (non-GET REST, GraphQL mutation/unknown kind, RPC non-read)."""
    method = method.upper()
    u = urlsplit(url)
    segs = [unquote(x) for x in u.path.split('/') if x]
    keep, volatile = [], []
    for k, v in parse_qsl(u.query, keep_blank_values=True):
        if JUNK_Q.match(k) or SIGN_Q.match(k) or (k.startswith('_') and v.isdigit()):
            volatile.append(k)
        else:
            keep.append((k, v))
    keep.sort()
    signed = any(SIGN_Q.match(k) for k in volatile)

    on_gql = bool(GQL_PATH.search(u.path))
    op = kind_ = None
    body = _json_or_none(req_body)
    if method == 'GET' and on_gql:
        qp = dict(keep)
        if 'query' in qp or 'operationName' in qp or 'extensions' in qp:
            ext = _json_or_none(qp.get('extensions'))
            body = {'query': qp.get('query'), 'operationName': qp.get('operationName')}
            if isinstance(ext, dict):
                body['extensions'] = ext
            keep = [(k, v) for k, v in keep if k not in _GQL_Q]

    if isinstance(body, list) and body and all(_looks_gql(x, on_gql) for x in body):      # batched GraphQL
        pairs = [_gql_one(x) for x in body]
        ops = sorted({o or '?' for o, _ in pairs})
        op = '+'.join(ops[:5]) + (f'+{len(ops) - 5}more' if len(ops) > 5 else '')
        kind_ = 'query' if all(k == 'query' for _, k in pairs) else 'mutation'
    elif _looks_gql(body, on_gql):
        op, kind_ = _gql_one(body)
    elif isinstance(body, dict) and 'jsonrpc' in body and isinstance(body.get('method'), str):
        op = 'rpc:' + body['method']
        kind_ = 'query' if _RPC_SAFE.search(body['method']) else 'mutation'

    safe = (kind_ == 'query') if op else (method in ('GET', 'HEAD', 'OPTIONS'))
    clean_path = '/' + '/'.join(segs)
    pathkey = '/' + '/'.join('{id}' if strong_kind(x) else x for x in segs)
    return {
        'method': method,
        'origin': f'{u.scheme}://{u.netloc}' if u.scheme else '',
        'segments': segs,
        'clean_path': clean_path,
        'query': keep,
        'query_names': sorted({k for k, _ in keep}),
        'volatile': volatile,
        'signed': signed,
        'operation': op,
        'op_kind': kind_,
        'safe': safe,
        'key': f'{method} {pathkey}' + (f'#{op}' if op else ''),
    }


def normalize_endpoint(method: str, url: str, req_body=None) -> tuple[str, str, list[str], str | None]:
    """-> (origin, clean_path, query_param_names, gql_op_name)
    origin            'https://shop.com' ('' for relative URLs)
    clean_path        decoded path, no query/fragment/trailing slash, NOT templated (feed to insert()/template())
    query_param_names sorted unique names, with cache-busters / tracking / signature params removed
    gql_op_name       GraphQL operationName (or pq_<hash> / anon_<hash>), JSON-RPC 'rpc:<method>', else None"""
    e = endpoint_info(method, url, req_body)
    return e['origin'], e['clean_path'], e['query_names'], e['operation']


def finalize_key(method, clean_path, gql_op, root):
    """Final endpoint key after the trie has learned templates: 'GET /api/orders/{order_id}/items'."""
    segs = [x for x in clean_path.split('/') if x]
    return f'{method.upper()} {name_params(template(root, segs))}' + (f'#{gql_op}' if gql_op else '')


# ============================================================================
# 2) SCHEMA INFERENCE
# ============================================================================
FMT = [('uuid', UUID), ('email', re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')),
       ('datetime', re.compile(r'^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}')),
       ('date', re.compile(r'^\d{4}-\d{2}-\d{2}$')), ('url', re.compile(r'^https?://')),
       ('numstr', re.compile(r'^-?\d+(\.\d+)?$'))]
EMAIL = FMT[1][1]


def dynkey(k):
    return bool(INT.match(k) or UUID.match(k) or HEX.match(k) or ULID.match(k) or EMAIL.match(k))


def maplike(v):
    """Object whose KEYS are data (ids / emails / uuids) -> treat as map<str, V>.
    Large fixed-schema objects with >20 normal field names (e.g. product details) stay regular objects."""
    if not v:
        return False
    if all(dynkey(k) for k in v):
        return True
    return len(v) > 20 and sum(dynkey(k) for k in v) * 2 >= len(v)


def key_kind(k):
    for nm, rx in (('uuid', UUID), ('int', INT), ('email', EMAIL), ('hex', HEX), ('ulid', ULID)):
        if rx.match(k):
            return nm
    return 'other'


def tname(v):
    if v is None:
        return 'null'
    if isinstance(v, bool):
        return 'bool'
    if isinstance(v, int):
        return 'int'
    if isinstance(v, float):
        return 'num'
    if isinstance(v, str):
        return 'str'
    return 'arr' if isinstance(v, list) else 'obj'


_SAFE_ENUM_VAL = re.compile(r'^[A-Za-z][A-Za-z0-9_-]{0,23}$')
_MAX_DEPTH = 32


class S:
    """Mergeable accumulator. 'unknown' (empty array, unseen) is the identity element.
    map_val: S | None  -> accumulated VALUE schema when objects are map<str, V> (keys are data)."""
    def __init__(s):
        s.n = 0
        s.types = Counter()
        s.fields = {}
        s.elem = None
        s.empty = 0
        s.fmt = Counter()
        s.vals = set()
        s.map_n = 0                 # how many observed objects were map-like
        s.map_val = None            # S | None
        s.keykind = Counter()       # kinds of dynamic keys seen (int/uuid/email/hex/ulid/other)

    def add(s, v, _depth=0):
        s.n += 1
        t = tname(v)
        s.types[t] += 1
        if _depth >= _MAX_DEPTH:
            return s
        if t == 'obj':
            if maplike(v):
                s.map_n += 1
                if s.map_val is None:
                    s.map_val = S()
                for k, x in v.items():
                    s.keykind[key_kind(k)] += 1
                    s.map_val.add(x, _depth + 1)
            else:
                for k, x in v.items():
                    s.fields.setdefault(k, S()).add(x, _depth + 1)      # child.n = presence count
        elif t == 'arr':
            s.empty += not v
            for x in v:
                if s.elem is None:
                    s.elem = S()
                s.elem.add(x, _depth + 1)
        elif t == 'str':
            fmt_name = next((nm for nm, rx in FMT if rx.match(v)), 'plain')
            s.fmt[fmt_name] += 1
            # Only retain short identifier-like plain strings for enum inference (never spaces, emails, JWTs, URLs)
            if fmt_name == 'plain' and len(s.vals) <= 12 and _SAFE_ENUM_VAL.match(v):
                s.vals.add(v)
        return s


def kind(s):
    ts = set(s.types) - {'null'}
    if 'int' in ts and 'num' in ts:
        ts.discard('int')                      # int + float -> number
    return ts, 'null' in s.types


def is_map(s):
    return s.map_n * 2 > s.types['obj']


def is_enum(s):
    n = s.types['str']                         # count STRING observations, not the whole (possibly polymorphic) node
    return 0 < len(s.vals) <= 8 and n >= 10 and len(s.vals) / n <= 0.5


def optional(parent, name):
    return parent.fields[name].n < parent.types['obj'] - parent.map_n


def skeleton(v, _depth=0):
    """What may be sent to a free LLM: types + formats only, never values or data-like keys."""
    t = tname(v)
    if _depth >= _MAX_DEPTH:
        return t
    if t == 'obj':
        if not v:
            return {}
        if maplike(v):
            return {'<key>': skeleton(next(iter(v.values())), _depth + 1)}
        return {('<key>' if dynkey(k) else k): skeleton(x, _depth + 1) for k, x in v.items()}   # PII hiding in a lone key
    if t == 'arr':
        return [skeleton(v[0], _depth + 1)] if v else []
    if t == 'str':
        return 'str:' + next((nm for nm, rx in FMT if rx.match(v)), 'plain')
    return t


# ---- JSON Schema (Draft-7) export -------------------------------------------------
MIN_SAMPLES = 2                                   # 'required' needs >= this many samples
_JT = {'int': 'integer', 'num': 'number', 'str': 'string', 'bool': 'boolean', 'arr': 'array', 'obj': 'object'}
_JF = {'uuid': 'uuid', 'email': 'email', 'datetime': 'date-time', 'date': 'date', 'url': 'uri'}


def _alt(s, t):
    if t == 'obj':
        if is_map(s):                                                   # map<str, V>
            out = {'type': 'object', 'additionalProperties': _schema(s.map_val)}
            kk = s.keykind.most_common(1)[0][0] if s.keykind else 'other'
            if kk == 'int':
                out['propertyNames'] = {'pattern': '^[0-9]+$'}
            elif kk == 'uuid':
                out['propertyNames'] = {'format': 'uuid'}
            return out
        po = s.types['obj'] - s.map_n
        out = {'type': 'object',
               'properties': {k: _schema(c) for k, c in s.fields.items()},
               'additionalProperties': True}
        req = sorted(k for k, c in s.fields.items() if c.n == po and po >= MIN_SAMPLES)
        if req:
            out['required'] = req
        return out
    if t == 'arr':
        return {'type': 'array', 'items': _schema(s.elem) if s.elem is not None else {}}
    out = {'type': _JT[t]}
    if t == 'str':
        if s.fmt:
            top, c = s.fmt.most_common(1)[0]
            if top in _JF and c / sum(s.fmt.values()) >= .95:
                out['format'] = _JF[top]
        if is_enum(s):
            out['enum'] = sorted(s.vals)
    return out


def _schema(s):
    ts, null = kind(s)
    if not ts:
        return {'type': 'null'} if null else {}                         # never observed -> "anything"
    alts = [_alt(s, t) for t in sorted(ts)]
    if len(alts) == 1:
        sch = alts[0]
        if null:
            sch['type'] = [sch['type'], 'null']
            if 'enum' in sch:
                sch['enum'] = sch['enum'] + [None]
        return sch
    return {'anyOf': alts + ([{'type': 'null'}] if null else [])}


def to_json_schema(s: S) -> dict:
    """S -> JSON Schema Draft-7. Nullable is expressed as {"type": ["string", "null"]}.
    'required' only when a field was present in every sample and there are >= MIN_SAMPLES samples.
    Map-like objects become {"type":"object","additionalProperties": <value schema>}."""
    return {'$schema': 'http://json-schema.org/draft-07/schema#', **_schema(s), 'x-samples': s.n}


# ============================================================================
# 3) DRIFT
# ============================================================================
W = dict(type=1.0, missing_required=1.0, null_nonnull=0.6, fmt=0.3, enum=0.15, new_field=0.1)


def conf(n):
    return max(0.0, 1 - 3 / n) if n else 0.0      # "rule of three"


def check(s, v, path='$', out=None, _depth=0):
    out = set() if out is None else out
    if _depth >= _MAX_DEPTH:
        return out
    t = tname(v)
    ts, nullable = kind(s)
    if t == 'null':
        if ts and not nullable:
            out.add((path, 'null_nonnull', W['null_nonnull'] * conf(s.n)))
        return out
    allowed = ts | ({'int'} if 'num' in ts else set())
    if ts and t not in allowed:
        out.add((path, 'type', W['type'] * min(1, s.n / 3)))
        return out
    if t == 'obj':
        if is_map(s):                                 # map<str, V>: judge the VALUES, never the keys
            for x in v.values():
                check(s.map_val, x, path + '{}', out, _depth + 1)
        else:
            po = s.types['obj'] - s.map_n
            for k, c in s.fields.items():
                if k in v:
                    check(c, v[k], f'{path}.{k}', out, _depth + 1)
                elif c.n == po:
                    out.add((f'{path}.{k}', 'missing_required', W['missing_required'] * conf(po)))
            if any(k not in s.fields for k in v):
                out.add((path, 'new_field', W['new_field']))
    elif t == 'arr' and s.elem is not None:
        for x in v[:20]:
            check(s.elem, x, path + '[]', out, _depth + 1)
    elif t == 'str' and s.fmt:
        top, c = s.fmt.most_common(1)[0]
        tot = sum(s.fmt.values())
        if top != 'plain' and c / tot >= .95 and not dict(FMT)[top].match(v):
            out.add((path, 'fmt', W['fmt'] * conf(tot)))
        if is_enum(s) and v not in s.vals:
            out.add((path, 'enum', W['enum']))
    return out


def evaluate(s, v):
    """check() + envelope test: a whole-response shape change must not hide behind low-confidence fields."""
    out = check(s, v)
    if tname(v) == 'obj' and not is_map(s) and len(s.fields) >= 3 and s.types['obj']:
        if len(set(v) & set(s.fields)) / len(s.fields) < .3:
            out.add(('$', 'envelope', 1.0))
    elif tname(v) != 'obj' and s.types['obj'] and not s.types.get(tname(v)):
        out.add(('$', 'envelope', 1.0))
    return out


def drift_score(violations):                      # noisy-OR, bounded [0, 1]
    p = 1.0
    for _, _, w in violations:
        p *= (1 - min(w, 1))
    return 1 - p


class DriftMonitor:
    """EWMA + 'sustained' rule against A/B noise: BROKEN needs >= 3 of the last 5 responses with d >= 0.5."""
    def __init__(s, alpha=.3):
        s.a, s.ewma, s.recent = alpha, 0.0, []

    def feed(s, d):
        s.ewma = s.a * d + (1 - s.a) * s.ewma
        s.recent = (s.recent + [d >= .5])[-5:]
        if sum(s.recent) >= 3:
            return 'BROKEN'
        return 'DRIFTING' if s.ewma >= .15 else 'OK'