#!/usr/bin/env python3
"""Precompute one model's summaries for a mined Source library."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from common import PROJECT
from llm_client import LLMConfig, MODEL_PROFILES, restrict_experiment_credentials


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-library', type=Path, required=True)
    parser.add_argument('--env-file', type=Path, default=PROJECT / '.env')
    parser.add_argument('--workers', type=int, default=1)
    parser.add_argument('--model', choices=tuple(MODEL_PROFILES), required=True)
    args = parser.parse_args()
    os.environ['BEHAVIOR_EXPERIMENT_MODEL'] = args.model
    restrict_experiment_credentials(args.env_file)
    config = LLMConfig.from_environment(args.env_file)
    output = args.source_library / 'summaries' / config.model.replace('/', '_')
    if output.exists():
        parser.error(f'output already exists: {output}')
    output.mkdir(parents=True)
    subprocess.run([sys.executable, str(Path(__file__).with_name('semanticize_templates.py')),
                    '--templates', str(args.source_library / 'behavior_templates.jsonl'),
                    '--instances', str(args.source_library / 'behavior_instances.jsonl'),
                    '--output', str(output), '--mode', 'llm', '--workers', str(args.workers),
                    '--env-file', str(args.env_file), '--llm-cache', str(output / 'cache')], check=True)
    (output / 'source_manifest.json').write_text(json.dumps({
        'model': config.model, 'api_model': config.api_model, 'reasoning_effort': config.reasoning_effort,
        'templates_sha256': hashlib.sha256((args.source_library / 'behavior_templates.jsonl').read_bytes()).hexdigest(),
        'instances_sha256': hashlib.sha256((args.source_library / 'behavior_instances.jsonl').read_bytes()).hexdigest(),
    }, indent=2) + '\n')


if __name__ == '__main__':
    main()
