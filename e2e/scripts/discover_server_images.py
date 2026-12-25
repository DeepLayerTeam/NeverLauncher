#!/usr/bin/env python3
"""Read-only discovery of exact installer image manifests. Never an approval.

No container is run, no game distribution is acquired, and EULA is not
accepted. Only the public itzg/minecraft-server repository is queried.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from live_join import no_duplicates, read_json, require
from build_server_candidates import LOADER_ENV, installer_java_major

REPOSITORY = 'itzg/minecraft-server'
REGISTRY = 'https://registry-1.docker.io/v2/' + REPOSITORY
AUTH = 'https://auth.docker.io/token?' + urlencode(dict(
    service='registry.docker.io', scope='repository:' + REPOSITORY + ':pull'))
DIGEST = re.compile(r'sha256:[0-9a-f]{64}\Z')
INDEX_TYPES = {'application/vnd.oci.image.index.v1+json',
               'application/vnd.docker.distribution.manifest.list.v2+json'}
MANIFEST_TYPES = {'application/vnd.oci.image.manifest.v1+json',
                  'application/vnd.docker.distribution.manifest.v2+json'}
ACCEPT = ', '.join(sorted(INDEX_TYPES | MANIFEST_TYPES))
ARCH = {'x86_64': 'amd64', 'aarch64': 'arm64'}
JAVA = (8, 16, 17, 21, 25)
MAX_BYTES = 8 * 1024**2


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Do not forward the public repository-scoped bearer token to another
        # host. No registry mirrors or arbitrary image repositories are used.
        raise RuntimeError('Unexpected Docker registry redirect')


def get(url, headers):
    require(urlsplit(url).hostname in ('auth.docker.io', 'registry-1.docker.io'),
            'Unexpected registry host')
    with build_opener(NoRedirect()).open(Request(url, headers=headers), timeout=20) as res:
        data = res.read(MAX_BYTES + 1)
        require(len(data) <= MAX_BYTES, 'Registry response too large')
        return data, res.headers


def decode(raw):
    obj = json.loads(raw, object_pairs_hook=no_duplicates)
    require(type(obj) is dict, 'Invalid registry JSON')
    return obj


def sha(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def check_manifest(raw, headers):
    digest = headers.get('Docker-Content-Digest', '')
    require(DIGEST.fullmatch(digest) is not None and digest == sha(raw),
            'Registry manifest digest mismatch')
    doc = decode(raw)
    require(doc.get('schemaVersion') == 2, 'Unsupported manifest schema')
    return digest, doc


def token(fetch=get):
    raw, _ = fetch(AUTH, {'Accept': 'application/json'})
    value = decode(raw).get('token')
    require(type(value) is str and 0 < len(value) <= 16384 and '\r' not in value and '\n' not in value,
            'Invalid Docker registry token')
    return value


def inspect(tag, bearer, fetch=get):
    require(tag in {'java'+str(j) for j in JAVA}, 'Unsupported installer tag')
    headers = {'Authorization': 'Bearer '+bearer, 'Accept': ACCEPT}
    raw, meta = fetch(REGISTRY+'/manifests/'+tag, headers)
    digest, doc = check_manifest(raw, meta)
    # Resolve the immutable digest again; the mutable tag is never used in a
    # candidate spec. A registry inconsistency is a hard failure.
    raw_again, meta_again = fetch(REGISTRY+'/manifests/'+digest, headers)
    require(check_manifest(raw_again, meta_again)[0] == digest and raw_again == raw,
            'Immutable manifest did not match tag resolution')
    media = doc.get('mediaType')
    require(media in INDEX_TYPES, 'Installer tag is not a multi-platform index; supply a separately reviewed override')
    manifests = doc.get('manifests')
    require(type(manifests) is list and manifests, 'Empty image index')
    platforms = {}
    for child in manifests:
        require(type(child) is dict, 'Invalid image index descriptor')
        platform = child.get('platform', {})
        require(type(platform) is dict, 'Invalid platform descriptor')
        arch = platform.get('architecture')
        if platform.get('os') != 'linux' or arch not in ARCH.values():
            continue  # attestation descriptors (unknown/unknown), other OS/arch
        # Docker arm64 may omit variant or specify the ordinary v8 ABI.
        if arch == 'arm64' and platform.get('variant', '') not in ('', 'v8'):
            continue
        d = child.get('digest', '')
        require(type(d) is str and DIGEST.fullmatch(d), 'Invalid platform digest')
        require(arch not in platforms, 'Ambiguous installer platform: '+arch)
        platforms[arch] = d
    require(platforms, 'No supported Linux image platforms')
    # Validate that the selected descriptors are genuine resolvable manifests.
    # The reviewed pin is the top-level index, not an architecture guessed
    # from a tag. Docker will select its exact platform child later.
    for arch, d in platforms.items():
        child, child_meta = fetch(REGISTRY+'/manifests/'+d, headers)
        actual, child_doc = check_manifest(child, child_meta)
        require(actual == d and child_doc.get('mediaType') in MANIFEST_TYPES,
                'Invalid child manifest for '+arch)
    return {'tag': tag, 'digest': digest, 'platforms': platforms}


def discover(rows, family, inspector):
    require(family in ('all', *LOADER_ENV), 'Invalid loader family')
    selected = [r for r in rows if r.get('required') is True and r.get('scope')=='client'
                and not r.get('matchingServer') and r.get('loader') in LOADER_ENV
                and (family=='all' or r['loader']==family)]
    require(selected, 'No ordinary mandatory loader targets')
    report = {'kind':'unapproved-installer-image-proposal', 'targetCount':len(selected),
              'images':{}, 'missing':{}, 'evidence':{}}
    for j in sorted({installer_java_major(r) for r in selected}):
        require(type(j) is int and j in JAVA, 'Unsupported Java major')
        group = [r for r in selected if installer_java_major(r)==j]
        key = str(j)
        try:
            result = inspector('java'+key)
            require(result['tag']=='java'+key and DIGEST.fullmatch(result['digest']),
                    'Invalid resolved installer index')
            report['evidence'][key] = result
            arches = {ARCH[r['arch']] for r in group}
            missing_arches = arches-set(result['platforms'])
            if missing_arches:
                report['missing'][key] = 'Missing installer platforms: '+', '.join(sorted(missing_arches))
            available = [r for r in group if ARCH[r['arch']] in result['platforms']]
            require(available, 'No required installer platforms available')
            entries = {}
            for r in available:
                entries.setdefault(r['loader'], {})[r['os']] = 'auto'
            report['images'][key] = {'image':REPOSITORY+'@'+result['digest'], 'serverEntries':entries,
                                     'architectures':sorted({r['arch'] for r in available})}
        except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
            report['missing'][key] = str(exc)[:400]
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets', type=Path, default=Path('compatibility/targets.json'))
    p.add_argument('--family', choices=('all', *LOADER_ENV), default='all')
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--report', type=Path, required=True)
    a = p.parse_args()
    rows = read_json(a.targets)['targets']
    try:
        bearer = token()
        report = discover(rows, a.family, lambda tag: inspect(tag, bearer))
    except (OSError, RuntimeError, ValueError) as exc:
        report = {'kind':'unapproved-installer-image-proposal', 'images':{},
                  'missing':{'registry':str(exc)[:400]}, 'evidence':{}}
    a.output.write_text(json.dumps(report['images'], indent=2, sort_keys=True)+'\n')
    a.report.write_text(json.dumps(report, indent=2, sort_keys=True)+'\n')
    print('UNAPPROVED installer image proposals:', len(report['images']))
    # Discovery is diagnostic. The caller must not dispatch with this map,
    # and incomplete acquisition planning retains its ordinary failing result.
    return 3 if report['missing'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
