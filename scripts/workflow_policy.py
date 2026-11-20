"""Validate workflow triggers and action pins against the reviewed release tree."""
import json
from pathlib import PurePosixPath
import re

import yaml


class WorkflowLoader(yaml.BaseLoader):
    # BaseLoader keeps the "on" key a string (GitHub uses YAML 1.2).
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value) or '<<' in mapping:
            raise ValueError('Duplicate or merged workflow mapping keys')
        return mapping


def document(tree, path):
    try:
        value = yaml.load(tree[path][0], Loader=WorkflowLoader)
    except (yaml.YAMLError, ValueError, TypeError) as error:
        raise ValueError(f'Invalid YAML in {path}: {error}') from error
    if not isinstance(value, dict):
        raise ValueError(f'Expected a YAML mapping in {path}')
    return value


def check_workflows(tree):
    paths = [name for name in tree
             if PurePosixPath(name).parent == PurePosixPath('.github/workflows')
             and PurePosixPath(name).suffix in ('.yml', '.yaml')]
    if not paths:
        return 0
    lock_path = '.github/actions.lock.json'
    if lock_path not in tree:
        raise ValueError('Missing ' + lock_path)
    manifest = json.loads(tree[lock_path][0])
    locked = manifest.get('actions') if isinstance(manifest, dict) else None
    if not isinstance(locked, dict) or any(
            not isinstance(row, dict) or not isinstance(row.get('commit'), str)
            or not re.fullmatch(r'[0-9a-f]{40}', row['commit']) for row in locked.values()):
        raise ValueError('Invalid action pins in ' + lock_path)

    def check_reference(ref, path):
        if isinstance(ref, str) and ref.startswith('./'):
            target = PurePosixPath(ref[2:])
            if not target.is_absolute() and '..' not in target.parts:
                return
        if not isinstance(ref, str):
            raise ValueError(f'Invalid action reference in {path}')
        match = re.fullmatch(r'([\w.-]+/[\w.-]+)(?:/[\w./-]+)?@([0-9a-f]{40})', ref)
        if not match or locked.get(match[1], {}).get('commit') != match[2]:
            raise ValueError(f'Action must match a reviewed lock-file commit in {path}: {ref}')

    def check_steps(steps, path):
        if not isinstance(steps, list) or not all(isinstance(step, dict) for step in steps):
            raise ValueError(f'Invalid workflow steps in {path}')
        for step in steps:
            if 'uses' in step:
                check_reference(step['uses'], path)

    for path in paths:
        workflow = document(tree, path)
        events = workflow.get('on')
        if isinstance(events, str):
            events = [events]
        if not isinstance(events, (list, dict)) or not events or 'pull_request_target' in events:
            raise ValueError(f'Missing events or forbidden pull_request_target trigger in {path}')
        jobs = workflow.get('jobs')
        if not isinstance(jobs, dict) or not jobs:
            raise ValueError(f'Missing jobs in {path}')
        for job in jobs.values():
            if not isinstance(job, dict):
                raise ValueError(f'Invalid job in {path}')
            if 'uses' in job:
                check_reference(job['uses'], path)
            if 'steps' in job:
                check_steps(job['steps'], path)
    # A local composite action can itself depend on external actions.
    for path in tree:
        if PurePosixPath(path).name in ('action.yml', 'action.yaml'):
            runs = document(tree, path).get('runs', {})
            if isinstance(runs, dict) and runs.get('using') == 'composite':
                check_steps(runs.get('steps'), path)
    return len(paths)
