#!/bin/bash
cd /tmp/amplihack-workstreams/ws-257
# Propagate session tree context so child recipes obey depth limits
export AMPLIHACK_TREE_ID=f9b4b15a
export AMPLIHACK_SESSION_DEPTH=2
export AMPLIHACK_MAX_DEPTH=6
export AMPLIHACK_MAX_SESSIONS=10
# Bake in the detected delegate so nested ClaudeProcess inherits it (S2)
export AMPLIHACK_DELEGATE='amplihack copilot'
export AMPLIHACK_WORKSTREAM_ISSUE=257
export AMPLIHACK_WORKSTREAM_PROGRESS_FILE=/tmp/amplihack-workstreams/state/ws-257.progress.json
export AMPLIHACK_WORKSTREAM_STATE_FILE=/tmp/amplihack-workstreams/state/ws-257.json
export AMPLIHACK_WORKTREE_PATH=''
# Invoke recipe runner directly via Rust CLI
exec amplihack recipe run default-workflow \
-c 'task_description=Run python3 -m mkdocs build --strict and fix any warnings/errors. Run cargo build and cargo test --workspace --doc. Create branch, commit all changes, and open single PR titled '"'"'docs: comprehensive sweep covering merged improvements'"'"'.' \
-c repo_path=. \
-c issue_number=257 \
-c workstream_state_file=/tmp/amplihack-workstreams/state/ws-257.json \
-c workstream_progress_file=/tmp/amplihack-workstreams/state/ws-257.progress.json \
-v
