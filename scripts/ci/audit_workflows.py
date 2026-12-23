#!/usr/bin/env python3
"""Static workflow inventory and fail-closed checks for reproducible CI inputs.

This checks definitions, not actual action availability or native acceptance.
Dynamic shell paths, secrets and expressions are deliberately not evaluated.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

import yaml

ROOT=Path(__file__).resolve().parents[2]


class StrictLoader(yaml.BaseLoader):
    pass


def mapping(loader,node):
    result={}
    for key_node,value_node in node.value:
        key=loader.construct_object(key_node,deep=True)
        if not isinstance(key,str) or key in result:
            raise ValueError(f'Invalid/duplicate YAML key at line {key_node.start_mark.line+1}: {key}')
        result[key]=loader.construct_object(value_node,deep=True)
    return result


StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,mapping)


def literal(value):
    return isinstance(value,str) and '${{' not in value


def load(path):
    doc=yaml.load(path.read_text(encoding='utf-8'),Loader=StrictLoader)
    if not isinstance(doc,dict) or not isinstance(doc.get('jobs'),dict) or not doc['jobs'] or 'on' not in doc:
        raise ValueError('Workflow must declare triggers and jobs')
    return doc


def validate_graph(jobs):
    graph={}
    for name,job in jobs.items():
        if not isinstance(job,dict):raise ValueError(f'Invalid job: {name}')
        deps=job.get('needs',[])
        if isinstance(deps,str):deps=[deps]
        if not isinstance(deps,list) or len(deps)!=len(set(deps)) or not set(deps)<=set(jobs):
            raise ValueError(f'{name}: missing or duplicate needs')
        graph[name]=deps
    done=set();active=set()
    def visit(name):
        if name in active:raise ValueError(f'Cyclic needs: {name}')
        if name in done:return
        active.add(name)
        for dep in graph[name]:visit(dep)
        active.remove(name);done.add(name)
    for name in graph:visit(name)


def go_version_file(path):
    m=re.search(r'^go\s+(\d+(?:\.\d+){1,2})\s*$',path.read_text(encoding='utf-8'),re.M)
    if not m:raise ValueError('Missing Go version in '+str(path))
    return tuple(int(v) for v in m.group(1).split('.'))


def audit(root):
    errors=[]; counts=Counter(); actions=Counter(); runners=Counter(); go_versions=Counter(); retries=[]; inventory=[]
    files=sorted((*root.glob('.github/workflows/*.yml'),*root.glob('.github/workflows/*.yaml')))
    if not files:errors.append('No workflows')
    for p in files:
        try:doc=load(p);validate_graph(doc['jobs'])
        except (OSError,ValueError,yaml.YAMLError,TypeError) as exc:
            errors.append(f'{p.name}: {exc}');continue
        counts['workflows']+=1
        for name,job in doc['jobs'].items():
            prefix=f'{p.name}/{name}'
            counts['jobs']+=1
            runner=job.get('runs-on','reusable-workflow')
            runners[json.dumps(runner,ensure_ascii=False) if isinstance(runner,list) else str(runner)]+=1
            job_steps=job.get('steps',[])
            if not isinstance(job_steps,list):errors.append(prefix+': invalid steps');continue
            counts['steps']+=len(job_steps)
            step_ids=set()
            for i,step in enumerate(job_steps):
                if not isinstance(step,dict):errors.append(f'{prefix}: invalid step {i}');continue
                if 'id' in step:
                    if step['id'] in step_ids:errors.append(f'{prefix}: duplicate step ID {step["id"]}')
                    step_ids.add(step['id'])
                if step.get('continue-on-error')=='true':retries.append(f'{prefix}/{step.get("id",i)}')
                use=step.get('uses','')
                if isinstance(use,str) and use:
                    actions[use]+=1
                    if use.startswith('./') and literal(use) and not (root/use).exists():errors.append(f'{prefix}: missing local action {use}')
                if not use.startswith('actions/setup-go@'):continue
                with_args=step.get('with',{})
                if not isinstance(with_args,dict):errors.append(prefix+': invalid Go setup');continue
                path=with_args.get('go-version-file'); explicit=with_args.get('go-version'); version=None
                if path and explicit:errors.append(prefix+': conflicting Go version inputs')
                if literal(path):
                    try:version=go_version_file(root/path);go_versions[path]+=1
                    except (OSError,ValueError) as exc:errors.append(f'{prefix}: {exc}')
                elif literal(explicit):
                    go_versions[explicit]+=1
                    match=re.match(r'^(\d+)\.(\d+)(?:\.(\d+))?$',explicit.replace('.x',''))
                    if match:version=tuple(int(x) for x in match.groups(default='0'))
                for pattern in str(with_args.get('cache-dependency-path','')).splitlines():
                    if pattern.strip() and literal(pattern) and not any(root.glob(pattern.strip())):
                        errors.append(f'{prefix}: Go cache path missing: {pattern}')
                # Explicit API working directory is a reliable, not heuristic, indication.
                default=(job.get('defaults') or {}).get('run',{}).get('working-directory')
                api_work=default=='services/api' or any(s.get('working-directory')=='services/api' for s in job_steps if isinstance(s,dict))
                if api_work and version is not None:
                    minimum=go_version_file(root/'services/api/go.mod')
                    if (*version,0,0)[:3]<(*minimum,0,0)[:3]:errors.append(f'{prefix}: Go toolchain older than services/api/go.mod')
            if isinstance(job.get('uses'),str) and job['uses'].startswith('./') and literal(job['uses']) and not (root/job['uses']).is_file():errors.append(prefix+': missing reusable workflow '+job['uses'])
        inventory.append({'workflow':p.name,'jobs':len(doc['jobs'])})
    return {'kind':'static-ci-definition-audit-not-certification','counts':dict(counts),'workflows':inventory,
            'actions':dict(sorted(actions.items())),'runnerExpressions':dict(sorted(runners.items())),
            'goVersionInputs':dict(sorted(go_versions.items())),'continueOnErrorSteps':retries,'errors':errors,
            'status':'blocked' if errors else 'validated'}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,default=ROOT);p.add_argument('--output',type=Path,required=True);args=p.parse_args()
    report=audit(args.root);args.output.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print(json.dumps(report['counts'],ensure_ascii=False))
    for error in report['errors']:print(error,file=sys.stderr)
    return 2 if report['errors'] else 0


if __name__=='__main__':raise SystemExit(main())
