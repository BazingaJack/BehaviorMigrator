# BehaviorMigrator

BehaviorMigrator mines historical smart-contract behavior, retrieves relevant behavior and setup evidence, and generates Foundry tests for target contracts.

## Installation

Install Python 3.11 or newer and the Python dependencies:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r Code/Src/requirements.txt
```

Tested tool versions: dsh 0.2.1-rc.2, forge/anvil 1.7.1, solc 0.8.24, and ItyFuzz (commit fb4e87a).

Also install Node.js and `@deepseek-ai/dsh` (`npm install -g @deepseek-ai/dsh`), Foundry (`forge` and `anvil`), the Solidity compiler versions required by your projects (installable through `py-solc-x`), and bubblewrap (`bwrap`) for the agent sandbox. Install ItyFuzz for the baseline. Source collection and fork execution require an RPC endpoint with historical state and trace support; Source screening and collection also use Etherscan.

## Configuration

Set the variables listed in `.env.example` in a repository-root `.env` as `NAME=value`, or export them in the environment. For ERC-897 proxy resolution, set `BEHAVIOR_ARAGON_PROXY_ADDRESSES` to a comma-separated list of addresses when needed. Collection uses `ETHERSCAN_API_KEY` and the configured RPC provider variables. Fork execution uses `BEHAVIOR_FORK_RPC_URL`. For the experiment runner, configure the corresponding `BEHAVIOR_DEEPSEEK_*`, `BEHAVIOR_QWEN_*`, or `BEHAVIOR_GPT_*` profile and `BEHAVIOR_EMBEDDING_*`. The selected model is used throughout each run. Standalone LLM runs use `BEHAVIOR_LLM_*`. Commands with `--env-file` can read a different file.

## Prepare inputs

Use a separate data root, referred to below as `$DATA`, and place generated artifacts under `$WORK`. Set `$PROJECT` to a Source project ID. Supply a frozen Source selection JSON as `$SOURCES`, with top-level `status: "frozen"`, `frozen_at`, `chain_id: 1`, `cutoff_block`, and a nonempty `sources` array. Each Source needs a unique `project_id`, `primary_contract`, and integer `effective_start_block` and `effective_end_block` within the cutoff; `related_contracts` and `core_version_evidence` may describe additional addresses and versions. The collector currently supports Ethereum mainnet. Save a copy as `$DATA/source_selection/frozen_sources.json` for setup recovery and raw-history descriptions.

The dataset has this structure:

```text
$DATA/
  collection_log.csv
  source_selection/frozen_sources.json
  source/<project>/
    transactions.jsonl
    traces/                         # paths referenced by transactions
    contracts/<version>/            # compilation material
    build/deployment.json
    build/discovery_candidates.json
  target/<project>/
    tasks.jsonl
    contracts/<version>/
      standard_input.json
      standard_output.json
      provenance.json
    build/deployment.json
    build/TargetDeployment.sol
    docs/project_documentation.txt  # optional
```

Each Source transaction contains `chain_id`, `tx_hash`, `block_number`, a successful `receipt`, `trace.opcode` and `trace.call` paths relative to `$DATA`, and `code_versions` mapping addresses to compilation directories. The trace files are gzip-compressed JSON. Source collection creates these records and materials.

Prepare Target code and compiler output yourself. Compiler input must include source contents; output must include ABI, documentation and AST information used for specification extraction and focal-body redaction. Each `provenance.json` identifies `compiler_version` and `fully_qualified_name`. Each line of `tasks.jsonl` must contain `task_id`, `project_id`, `target_version`, `contract` (`file.sol:Contract`), `contract_address` (task metadata), `function_signature`, `specification_files` (dataset-relative paths, with the relevant `standard_input.json` first), and nonempty `specification_locations` (for example `[{"kind":"natspec","method":"f()"}]`). Include usable NatSpec, project documentation, or `specification_segments` with `text` and `source`. Tasks without specification text are excluded. Do not include vulnerability labels or focal function bodies in generator inputs.

For each Target, provide a fresh deployment fixture in `build/TargetDeployment.sol` defining `TargetDeployment` and `_deployTargetFixture()`. Its `build/deployment.json` must contain a `fixed_deployment` object with `file: "TargetDeployment.sol"`, `contract: "TargetDeployment"`, and `entrypoint: "_deployTargetFixture()"`. Optional `administrator`, `boundary`, and `created_contracts` describe the fixture to the planner; `libraries` and `contract_entrypoints` support project-specific compilation and entry points. The fixture must deploy the Target afresh; it must not restore Target historical state or use live Target addresses. Source history is setup evidence, not an oracle.

Prepare `$META/projects.csv`, `$META/split.json`, and `$META/collection_config.json` for the chosen Source and Target projects. `projects.csv` uses the fields defined by `build_dataset.FIELDS`, including `project_id`, `group_id`, `source_hash`, and any per-project block windows. `split.json` contains `source` and `target` arrays of project IDs and a `groups` mapping with distinct Source and Target groups. `collection_config.json` contains `scope: "source_and_target"` and inclusive `start_block` and `end_block`; each retained Source transaction must fall in the global and project windows. `collection_log.csv` must exist in `$DATA`. The preparation command validates the data, freezes a copy of metadata and writes a manifest and pipeline queues to a **new** output directory. It leaves the data root untouched.

## Workflow

Commands below use placeholder paths and project IDs; set the variables to your own inputs and use new output paths. `python Code/Src/main.py COMMAND --help` lists all options. Screening, collection, model calls, index construction, and execution can incur external requests or compute costs.

### Screen and collect Sources

For a pairwise family check, supply standard compiler input and output JSON for each contract. Candidate screening takes a JSON object with `protocol` and an `addresses` array, and a references JSON array with `input`, `output`, and `contract` fields. Activity screening takes saved normal transaction and log responses.

```sh
python Code/Src/main.py check-family --left-input "$LEFT_INPUT" --left-output "$LEFT_OUTPUT" --left-contract 'A.sol:A' --right-input "$RIGHT_INPUT" --right-output "$RIGHT_OUTPUT" --right-contract 'B.sol:B' --report "$WORK/family.json"
python Code/Src/main.py screen-source --config "$CANDIDATE_JSON" --references "$REFERENCES_JSON" --output "$WORK/screen"
python Code/Src/main.py screen-activity --address "$ADDRESS" --start-block "$START_BLOCK" --end-block "$END_BLOCK" --normal "$NORMAL_JSON" --logs "$LOGS_JSON" --output "$WORK/activity"
python Code/Src/main.py collect-source --dataset "$DATA" --sources "$SOURCES" --project "$PROJECT"
```

### Mine and index Source behavior

Generate a single-project mining queue, mine it, then precompute summaries for each model that will reuse the library. For a combined library, use the full queue produced by `prepare-input` below instead.

```sh
python Code/Src/main.py mining-input --dataset "$DATA" --project "$PROJECT" --output "$WORK/mining.jsonl"
python Code/Src/main.py mine --dataset "$DATA" --input "$WORK/mining.jsonl" --output "$WORK/library"
python Code/Src/main.py source-summaries --source-library "$WORK/library" --model deepseek-v4-flash
python Code/Src/main.py source-summaries --source-library "$WORK/library" --model qwen3.6-plus
python Code/Src/main.py source-summaries --source-library "$WORK/library" --model gpt-5.4
```

Build an inventory and writer index per Source. Supply `--writer-index-dir` as the parent containing project index directories. When recovery produces a cross-transaction producer queue, collect it in a separate output directory and use `--producer-graphs` with `--include-producer-templates` in a subsequent run (without `--source-library`, since those templates require fresh summaries).

```sh
python Code/Src/main.py writer-inventory --dataset "$DATA" --sources "$SOURCES" --output "$WORK/inventory.json"
python Code/Src/main.py writer-index --dataset "$DATA" --sources "$SOURCES" --project "$PROJECT" --candidates "$DATA/source/$PROJECT/build/discovery_candidates.json" --sampled "$DATA/source/$PROJECT/transactions.jsonl" --inventory "$WORK/inventory.json" --index-output "$WORK/index/$PROJECT"
python Code/Src/main.py collect-producers --dataset "$DATA" --sources "$SOURCES" --project "$PROJECT" --queue "$PRODUCER_QUEUE" --producer-output "$WORK/producers"
```

### Freeze inputs and run

```sh
python Code/Src/main.py prepare-input --dataset "$DATA" --metadata "$META" --output "$WORK/input"
BEHAVIOR_EXPERIMENT_MODEL=deepseek-v4-flash python Code/Src/main.py run --dataset "$DATA" --input "$WORK/input" --output "$WORK/run" --method-mode llm --embedding-mode api --source-library "$WORK/library" --writer-index-dir "$WORK/index"
python Code/Src/main.py summarize --output "$WORK/run"
# After collecting the producer queue from a first run, optionally run:
BEHAVIOR_EXPERIMENT_MODEL=deepseek-v4-flash python Code/Src/main.py run --dataset "$DATA" --input "$WORK/input" --output "$WORK/run-with-producers" --method-mode llm --embedding-mode api --writer-index-dir "$WORK/index" --producer-graphs "$WORK/producers/producer_graphs.jsonl" --include-producer-templates
```

`run` defaults to deterministic method and embedding modes; the example selects the DeepSeek profile and opts into LLM and API embeddings. A precomputed Source library must contain mining outputs and summaries for the selected model. Omit `--source-library` to mine the prepared queue in the run. Set `--fork-config` when dependencies require a permitted fork; Targets must still be freshly deployed.

### Run experiments and summarize

The matrix reads the tasks from the CSV file given by `--tasks-csv` (columns `benchmark`, `project`, `contract`, `signature`), runs each selected model separately, and repeats each method condition three times with isolated run caches and a shared embedding cache. Its default conditions include the full method, `target_only`, `raw_history`, the three ablations and ItyFuzz. Ablations use a saved sample of 200 tasks with seed 20261123 and run with `deepseek-v4-flash`. ItyFuzz uses seeds 1, 2 and 3. Use `--projects`, `--conditions`, and `--workers` to select work; rerun the same command to resume completed tasks.

```sh
python Code/Src/main.py experiments --dataset "$DATA" --input "$WORK/input" --tasks-csv "$TASKS_CSV" --output "$WORK/experiments" --model deepseek-v4-flash --source-library "$WORK/library" --writer-index-dir "$WORK/index" --workers 2
python Code/Src/main.py experiments --dataset "$DATA" --input "$WORK/input" --tasks-csv "$TASKS_CSV" --output "$WORK/experiments" --model qwen3.6-plus --conditions full,target_only,raw_history --source-library "$WORK/library" --writer-index-dir "$WORK/index" --workers 2
python Code/Src/main.py experiments --dataset "$DATA" --input "$WORK/input" --tasks-csv "$TASKS_CSV" --output "$WORK/experiments" --model gpt-5.4 --conditions full,target_only,raw_history --source-library "$WORK/library" --writer-index-dir "$WORK/index" --workers 2
python Code/Src/main.py ityfuzz --dataset "$DATA" --project "$TARGET_PROJECT" --task "$TASK_JSON" --tasks "$TASKS_JSON" --output "$WORK/ityfuzz" --env-file .env --seed 1
```

For standalone ItyFuzz, `$TASK_JSON` is one task object and `$TASKS_JSON` is a JSON array of tasks for the project. The experiment matrix writes aggregate results to `<output>/<version>/SUMMARY.json` and individual records to `<output>/<version>/<project>/<condition>/<task>/run_N/RUN_RECORD.json` (ItyFuzz uses `seed_N` directories).
