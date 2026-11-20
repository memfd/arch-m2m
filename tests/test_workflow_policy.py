import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from workflow_policy import check_workflows, document


class WorkflowPolicyTests(unittest.TestCase):
    def tree(self, workflow):
        lock = {'actions': {'org/tool': {'commit': 'a' * 40}}}
        return {'.github/workflows/fixture.yaml': (workflow.encode(), 0o644),
                '.github/actions.lock.json': (json.dumps(lock).encode(), 0o644)}

    def test_yaml_extension_quoted_keys_and_lock_drift(self):
        doc = """on: [push]
jobs:
  test:
    steps:
      - { 'uses': 'org/tool/path@REV' }
      - run: echo pull_request_target
"""
        self.assertEqual(check_workflows(self.tree(doc.replace('REV', 'a' * 40))), 1)
        for revision in ('v1', 'b' * 40):
            with self.subTest(revision=revision), self.assertRaisesRegex(ValueError, 'lock-file'):
                check_workflows(self.tree(doc.replace('REV', revision)))

    def test_mapping_trigger_reusable_workflow_and_composite(self):
        doc = 'on: {workflow_dispatch: {}}\njobs: {build: {uses: "org/tool/.github/workflows/build.yml@' + 'a'*40 + '"}}'
        self.assertEqual(check_workflows(self.tree(doc)), 1)
        with self.assertRaisesRegex(ValueError, 'pull_request_target'):
            check_workflows(self.tree(doc.replace('workflow_dispatch', 'pull_request_target')))
        tree = self.tree(doc)
        tree['.github/actions/fixture/action.yml'] = (b'runs: {using: composite, steps: [{uses: org/missing@main}]}', 0o644)
        with self.assertRaisesRegex(ValueError, 'lock-file'):
            check_workflows(tree)

    def test_semantic_runner_cannot_be_requested_on_a_pull_request(self):
        root = Path(__file__).resolve().parents[1]
        name = '.github/workflows/semantic-roundtrip.yml'
        workflow = document({name: ((root / name).read_bytes(), 0o644)}, name)
        self.assertEqual(set(workflow['on']), {'workflow_dispatch'})
        job = workflow['jobs']['roundtrip']
        self.assertEqual(job['environment'], 'criu-integration')
        self.assertIn('github.event.repository.default_branch', job['if'])
        self.assertIn('inputs.confirm_disposable_vm', job['if'])
        self.assertIn('arch-m2m-ephemeral', job['runs-on'])
        commands = [s['run'] for s in job['steps'] if 'run' in s]
        self.assertIn('--check-only', commands[0])
        self.assertIn('run_semantic_roundtrip.py --confirm-disposable', commands[-1])
        self.assertNotIn('--check-only', commands[-1])

    def test_duplicate_keys_refused(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            check_workflows(self.tree('on: [push]\non: [pull_request]\njobs: {x: {steps: []}}'))
