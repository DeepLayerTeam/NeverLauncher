#!/usr/bin/env python3
"""Fan out real candidate preparation from a readiness report. Never approve it."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from compatibility_preflight import ACQUISITION_CODES, gh_json, asset_inventory
from fetch_server_bundle import REPO
from live_join import ID, read_json, require
from build_server_candidates import IMAGE, ENTRY, candidate_command

WORKFLOW = 'compatibility-server-candidates.yml'
RUN = re.compile(r'[1-9][0-9]{0,19}\Z')
SHA = re.compile(r'[0-9a-f]{40}\Z')


def checked_run(repo, run_id):
    require(REPO.fullmatch(repo) and RUN.fullmatch(run_id), 'Invalid repository/run ID')
    run = gh_json(['api', f'repos/{repo}/actions/runs/{run_id}'])
    require(str(run.get('id')) == run_id and run.get('status') == 'completed' and
            (run.get('head_repository') or {}).get('full_name', '').lower() == repo.lower() and
            run.get('path', '').split('@', 1)[0] == '.github/workflows/compatibility.yml' and
            isinstance(run.get('head_sha'), str) and SHA.fullmatch(run['head_sha']) and
            type(run.get('run_attempt')) is int and run['run_attempt'] > 0,
            'Expected completed Compatibility run in the same repository')
    return run


FAMILIES = ('vanilla', 'fabric', 'quilt', 'forge', 'neoforge')


def batch_inputs(targets, report, overrides, artifact_names, *, source_run, loader_family='all'):
    require(loader_family == 'all' or loader_family in FAMILIES, 'Invalid acquisition family')
    require(type(report) is dict and report.get('kind') == 'dependency-readiness-not-certification', 'Invalid readiness report')
    rows = {r['id']: r for r in targets['targets'] if r['required']}
    require(report.get('targetCount') == len(rows), 'Readiness report does not cover current required matrix')
    require(type(overrides) is dict, 'Reviewed overrides must be an object')
    blockers = report.get('blockers')
    require(type(blockers) is list and report.get('blockedCount') == len(blockers), 'Invalid readiness blocker list')
    wanted = {}
    seen = set()
    for blocker in blockers:
        require(type(blocker) is dict and type(blocker.get('target')) is str and ID.fullmatch(blocker['target']), 'Invalid blocker')
        target = blocker['target']
        require(target in rows and target not in seen, 'Unknown or duplicate blocker')
        seen.add(target)
        row = rows[target]
        require(blocker.get('loader') == row['loader'] and blocker.get('minecraft') == row['minecraft'], 'Blocker identity mismatch')
        if blocker.get('reason') in ACQUISITION_CODES and row['scope'] == 'client' and not row.get('matchingServer'):
            wanted[target] = row
    require(set(overrides) <= set(wanted), 'Reviewed overrides must be for missing acquisition targets only')
    # Family filtering limits acquisition only; the full report is still validated.
    if loader_family != 'all':
        wanted = {target: row for target, row in wanted.items() if row['loader'] == loader_family}
        overrides = {target: spec for target, spec in overrides.items() if target in wanted}
    for target, override in overrides.items():
        candidate_command(wanted[target], override, Path('/tmp/nl-validate-override'))
    batches, missing = [], []
    for loader in FAMILIES:
        valid = []
        for target in sorted(t for t, r in wanted.items() if r['loader'] == loader):
            if target not in overrides and 'compatibility-' + target not in artifact_names:
                missing.append(target)
            else:
                valid.append(target)
        for start in range(0,len(valid),32):
            ids=valid[start:start+32]
            batches.append({'source_run_id':source_run, 'loader_family':loader,
                            'target_ids_json':json.dumps(ids,separators=(',',':')),
                            'spec_json':json.dumps({t:overrides[t] for t in ids if t in overrides},separators=(',',':'))})
    return batches, missing


def filter_configured_batches(batches, missing_images):
    """Keep independently configured targets, preserving exact overrides and IDs."""
    blocked = set(missing_images)
    result = []
    for batch in batches:
        ids = [target for target in json.loads(batch['target_ids_json']) if target not in blocked]
        if not ids:
            continue
        overrides = json.loads(batch['spec_json'])
        result.append({**batch, 'target_ids_json': json.dumps(ids, separators=(',', ':')),
                       'spec_json': json.dumps({t: overrides[t] for t in ids if t in overrides}, separators=(',', ':'))})
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True)
    p.add_argument('--source-run', required=True, help='Completed run containing genuine installation evidence')
    p.add_argument('--readiness-run', required=True, help='Completed run containing dependency-readiness artifact')
    p.add_argument('--targets', type=Path, default=Path('compatibility/targets.json'))
    p.add_argument('--overrides', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--ref', default='main')
    p.add_argument('--loader-family', choices=('all', *FAMILIES), default='all',
                   help='Prepare one loader family independently of blockers in other families')
    p.add_argument('--allow-partial', action='store_true',
                   help='Dispatch only complete subsets; report unresolved targets and return nonzero')
    p.add_argument('--apply', action='store_true')
    p.add_argument('--accept-minecraft-eula', action='store_true')
    args=p.parse_args()
    require(not args.apply or args.accept_minecraft_eula, 'Dispatch requires explicit EULA acceptance')
    require(args.ref == 'main', 'Candidate fan-out uses the reviewed main branch')
    checked_run(args.repo,args.source_run)
    ready=checked_run(args.repo,args.readiness_run)
    with tempfile.TemporaryDirectory(prefix='nl-readiness-') as tmp:
        folder=Path(tmp)
        subprocess.run(['gh','run','download',args.readiness_run,'--repo',args.repo,'--name',f"dependency-readiness-{args.readiness_run}-{ready['run_attempt']}",'--dir',tmp],check=True,timeout=120)
        path=folder/'compatibility-preflight.json'
        require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 1024**2,'Missing readiness artifact')
        report=read_json(path)
    require(report.get('commit') == ready['head_sha'] and report.get('runId') == args.readiness_run and report.get('runAttempt') == ready['run_attempt'], 'Readiness run identity mismatch')
    batches,missing=batch_inputs(read_json(args.targets),report,read_json(args.overrides),asset_inventory(args.repo,'run',args.source_run),source_run=args.source_run, loader_family=args.loader_family)
    target_rows = {r['id']: r for r in read_json(args.targets)['targets']}
    image_map = json.loads(os.environ.get('CONFIG_IMAGE_MAP') or '{}')
    require(type(image_map) is dict, 'Invalid reviewed image map')
    missing_images = []
    for batch in batches:
        overrides = json.loads(batch['spec_json'])
        for target in json.loads(batch['target_ids_json']):
            if target in overrides:
                continue
            row = target_rows[target]
            image = image_map.get(str(row['javaMajor']))
            if not isinstance(image, dict) or set(image) != {'image', 'serverEntries'} or not isinstance(image.get('image'), str) or not IMAGE.fullmatch(image['image']) or not isinstance(image.get('serverEntries'), dict):
                missing_images.append(target); continue
            entry = image['serverEntries'].get(row['loader'])
            if isinstance(entry, dict):
                entry = entry.get(row['os'])
            elif row['os'] != 'linux':
                entry = None
            if not isinstance(entry, str) or not (entry == 'auto' or (ENTRY.fullmatch(entry) and entry.endswith(('.jar', '.sh', '.bat')))) or (row['os'] == 'windows' and entry.endswith('.sh')) or (row['os'] != 'windows' and entry.endswith('.bat')):
                missing_images.append(target)
    dispatchable = filter_configured_batches(batches, missing_images)
    result={'kind':'candidate-dispatch-not-approval','loaderFamily':args.loader_family,'allowPartial':args.allow_partial,'sourceRunId':args.source_run,'readinessRunId':args.readiness_run,
            'missingEvidence':missing,'missingImageConfiguration':missing_images,'batches':batches,'dispatchableBatches':dispatchable,'dispatched':[]}
    def save():
        args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    save()
    if args.apply:
        # Partial acquisition is explicitly opt-in. It is not certification, and
        # incomplete acquisition still exits nonzero. No incomplete child batch
        # is dispatched: every selected target has evidence and configuration.
        require(args.allow_partial or (not missing and not missing_images),
                'Missing source evidence or reviewed image configuration; see dispatch report')
        require(dispatchable, 'No complete candidate batches to dispatch; see dispatch report')
        for batch in dispatchable:
            fields={**batch,'accept_minecraft_eula':'true'}
            subprocess.run(['gh','workflow','run',WORKFLOW,'--repo',args.repo,'--ref',args.ref,'--json'],input=json.dumps(fields),text=True,check=True,timeout=90)
            result['dispatched'].append(batch['target_ids_json']);save()
    print(f"Candidate batches: {len(batches)}; missing evidence: {len(missing)}; dispatched: {len(result['dispatched'])}. Not approval/certification.")
    return 3 if missing or missing_images else 0


if __name__=='__main__': raise SystemExit(main())
