#!/usr/bin/env python3
"""Import exactly the independently reviewed bytes of a same-commit proposal.

This selects image pins, not server bundle approval or EULA acceptance.
Only a manual workflow dispatch can apply the imported map.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from live_join import no_duplicates, require

WORKFLOW = '.github/workflows/compatibility-server-bootstrap.yml'
ARTIFACT = 'unapproved-server-bootstrap-plan'
MAX_MAP = 128 * 1024


def verify_run(run, repo, commit, run_id):
    require(isinstance(run, dict), 'Invalid proposal run metadata')
    require(str(run.get('id')) == run_id and run.get('status') == 'completed',
            'Proposal run must be completed and match the requested ID')
    require((run.get('head_repository') or {}).get('full_name') == repo
            and run.get('head_sha') == commit and run.get('head_branch') == 'main'
            and str(run.get('path', '')).split('@', 1)[0] == WORKFLOW,
            'Proposal must come from the same repository, workflow and exact main commit')


def verify_map(path, approved_sha):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= MAX_MAP,
            'Missing or unsafe proposed-images.json')
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == approved_sha, 'Reviewed image-map SHA-256 mismatch')
    obj = json.loads(raw, object_pairs_hook=no_duplicates)
    require(type(obj) is dict and obj, 'Reviewed image map must be a nonempty JSON object')
    return raw


def import_map(repo, run_id, commit, approved_sha, output, run=subprocess.run):
    require(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo), 'Invalid repository')
    require(re.fullmatch(r'[1-9][0-9]{0,19}', run_id), 'Invalid proposal run ID')
    require(re.fullmatch(r'[0-9a-f]{40}', commit), 'Invalid source commit')
    require(re.fullmatch(r'[0-9a-f]{64}', approved_sha), 'Explicit reviewed SHA-256 is required')
    result = run(['gh', 'api', f'repos/{repo}/actions/runs/{run_id}'], check=True,
                 capture_output=True, timeout=60)
    verify_run(json.loads(result.stdout, object_pairs_hook=no_duplicates), repo, commit, run_id)
    with tempfile.TemporaryDirectory(prefix='nl-reviewed-images-') as tmp:
        directory = Path(tmp)
        run(['gh', 'run', 'download', run_id, '--repo', repo, '--name', ARTIFACT,
             '--dir', str(directory)], check=True, timeout=120)
        candidate = directory / 'proposed-images.json'
        require(candidate.resolve().parent == directory.resolve(), 'Unsafe image-map path')
        data = verify_map(candidate, approved_sha)
        # Never overwrite an existing map or follow a destination symlink.
        with output.open('xb') as stream:
            stream.write(data)
    print('Imported exactly the reviewed image map; server candidates still require approval')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True)
    p.add_argument('--run-id', required=True)
    p.add_argument('--commit', required=True)
    p.add_argument('--sha256', required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    import_map(a.repo, a.run_id, a.commit, a.sha256, a.output)


if __name__ == '__main__':
    main()
