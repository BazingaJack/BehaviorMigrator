#!/usr/bin/env python3
"""BehaviorMigrator command-line entry point."""
import argparse
import runpy
import sys
from pathlib import Path

COMMANDS = {
    'check-family': ('check_source_family', 'Compare Source contract families'),
    'screen-source': ('screen_source_candidate', 'Screen a Source candidate'),
    'screen-activity': ('screen_source_activity', 'Screen Source activity'),
    'collect-source': ('build_dataset', 'Collect Source history'),
    'mining-input': ('make_mining_input', 'Prepare a mining queue'),
    'mine': ('mine_behaviors', 'Mine behavior templates'),
    'source-summaries': ('prepare_source_summaries', 'Prepare Source summaries'),
    'writer-index': ('build_writer_index', 'Build a writer index'),
    'writer-inventory': ('inventory_writer_inputs', 'Inventory writer inputs'),
    'collect-producers': ('collect_cross_tx_producers', 'Collect producer transactions'),
    'prepare-input': ('prepare_existing_dataset', 'Freeze a dataset and prepare pipeline inputs'),
    'run': ('run_pipeline', 'Run the method'),
    'experiments': ('run_experiment_suite', 'Run the experiment matrix'),
    'ityfuzz': ('run_ityfuzz_project', 'Run the ItyFuzz baseline'),
    'summarize': ('summarize_pipeline', 'Summarize a pipeline run'),
}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=COMMANDS, help='command to run')
    parser.epilog = '\n'.join(f'{name:18} {description}' for name, (_, description) in COMMANDS.items())
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    args = parser.parse_args(sys.argv[1:2])
    rest = sys.argv[2:]
    module = COMMANDS[args.command][0]
    sys.argv = [str(Path(__file__).with_name(module + '.py')), *rest]
    runpy.run_module(module, run_name='__main__')

if __name__ == '__main__':
    main()
