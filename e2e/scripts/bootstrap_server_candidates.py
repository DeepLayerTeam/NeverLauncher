#!/usr/bin/env python3
"""Resolve candidate versions without a preceding client run. Never approve bundles."""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import re
from pathlib import Path
import subprocess
from urllib.parse import urlsplit
from build_server_candidates import candidate_command, reviewed_image_for, LOADER_ENV
from live_join import ID, SHA, read_json, no_duplicates, require

HOSTS = dict(fabric='meta.fabricmc.net', quilt='meta.quiltmc.org',
             forge='maven.minecraftforge.net', neoforge='maven.neoforged.net')


def resolve(cli, key):
    loader, mc, selector = key
    raw = subprocess.check_output([str(cli), 'runtime', 'server-candidate-resolution',
                                   '--loader', loader, '--minecraft', mc, '--loader-version', selector],
                                  text=True, timeout=135)
    return json.loads(raw, object_pairs_hook=no_duplicates)


def plan(rows, images, family, resolver, overrides=None):
    require(family in ('all', *LOADER_ENV), 'Invalid loader family')
    require(type(images) is dict and (overrides is None or type(overrides) is dict), 'Invalid image or override map')
    selected = [r for r in rows if r.get('required') is True and r['scope']=='client'
                and not r.get('matchingServer') and r['loader'] in LOADER_ENV
                and (family=='all' or r['loader']==family)]
    require(selected and len({r['id'] for r in selected}) == len(selected), 'Invalid target inventory')
    overrides = overrides or {}
    require(set(overrides) <= {r['id'] for r in selected}, 'Override outside selected family')
    keys = sorted({(r['loader'],r['minecraft'],r['loaderVersion']) for r in selected if r['id'] not in overrides})
    def checked(key):
        try:
            data = resolver(key)
            url = urlsplit(data['sourceURL'])
            require(data['kind']=='server-candidate-resolution-not-certification' and
                    (data['loader'],data['minecraft'],data['selector'])==key and
                    url.scheme=='https' and url.netloc==HOSTS[key[0]] and
                    isinstance(data['sourceSha256'],str) and SHA.fullmatch(data['sourceSha256']), 'Invalid source evidence')
            return data, None
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, subprocess.SubprocessError) as exc:
            return None, str(exc)[:400]
    with ThreadPoolExecutor(max_workers=4) as pool:
        resolved = dict(zip(keys,pool.map(checked,keys)))
    specs, missing, evidence = {}, {}, {}
    for r in selected:
        target = r['id']
        try:
            require(ID.fullmatch(target), 'Invalid target ID')
            if target in overrides:
                spec = overrides[target]
            else:
                data,error = resolved[(r['loader'],r['minecraft'],r['loaderVersion'])]
                require(data is not None, error or 'No resolution')
                require(type(data['javaMajor']) is int and data['javaMajor']==r['javaMajor'], 'Java major mismatch')
                evidence[target] = data
                image,entry = reviewed_image_for(r,images)
                spec = dict(image=image,loaderVersion=data['loaderVersion'],serverEntry=entry)
            candidate_command(r,spec,Path('/tmp/nl-candidate-plan'))
            specs[target]=spec
        except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
            missing[target]=str(exc)[:400]
    batches=[]
    for loader in LOADER_ENV:
        targets=sorted(r['id'] for r in selected if r['loader']==loader and r['id'] in specs)
        for i in range(0,len(targets),8):
            batches.append(dict(loader=loader,spec={t:specs[t] for t in targets[i:i+8]}))
    return dict(kind='unapproved-server-acquisition-plan',targetCount=len(selected),readyCount=len(specs),missing=missing,resolution=evidence,batches=batches)


def dispatch(report, repo, apply, accepted, allow_partial, run=subprocess.run, *, source_commit=None):
    if not apply: return
    require(accepted,'Explicit Minecraft EULA acceptance required')
    require(source_commit is None or re.fullmatch(r'[0-9a-f]{40}',source_commit),'Invalid source commit')
    require(allow_partial or not report['missing'],'Incomplete plan; review missing targets or explicitly permit independent batches')
    require(report['batches'],'No ready candidate batches')
    failures=[]
    for batch in report['batches']:
        try:
            cmd=['gh','workflow','run','compatibility-server-candidates.yml','--repo',repo,'--ref','main','-f','accept_minecraft_eula=true','-f','spec_json='+json.dumps(batch['spec'],separators=(',',':'))]
            if source_commit is not None: cmd += ['-f','expected_source_sha='+source_commit]
            run(cmd,check=True,timeout=60)
            batch['dispatch']='requested'
        except (OSError,subprocess.SubprocessError) as exc:
            batch['dispatch']='failed'; failures.append(str(exc)[:300])
    require(not failures,'One or more dispatches failed: '+str(failures))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cli',type=Path,required=True); p.add_argument('--images',type=Path,required=True)
    p.add_argument('--targets',type=Path,default=Path('compatibility/targets.json')); p.add_argument('--overrides',type=Path,required=True)
    p.add_argument('--family',choices=('all',*LOADER_ENV),default='all'); p.add_argument('--output',type=Path,required=True)
    p.add_argument('--repo',required=True); p.add_argument('--apply',action='store_true'); p.add_argument('--accept-minecraft-eula',action='store_true'); p.add_argument('--allow-partial',action='store_true')
    p.add_argument('--source-commit',help='Exact checked-out revision required by child workflows')
    p.add_argument('--proposed-images',action='store_true',help='Use unapproved registry discoveries for plan only')
    a=p.parse_args()
    if a.proposed_images and a.apply:
        p.error('Registry discoveries cannot be dispatched until independently reviewed')
    report=plan(read_json(a.targets)['targets'],read_json(a.images),a.family,lambda key:resolve(a.cli,key),read_json(a.overrides))
    report['sourceCommit'] = a.source_commit
    report['imageMapStatus'] = 'proposed-unreviewed' if a.proposed_images else 'operator-supplied'
    try:
        dispatch(report,a.repo,a.apply,a.accept_minecraft_eula,a.allow_partial,source_commit=a.source_commit)
    finally:
        a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(f"Candidate plans ready: {report['readyCount']}/{report['targetCount']}; unapproved, not certification")
    return 3 if report['missing'] else 0

if __name__=='__main__':
    raise SystemExit(main())
