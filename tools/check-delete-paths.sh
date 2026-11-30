#!/usr/bin/env bash
# Grep proof that an iCloud delete of a RAW original can only be sent through
# the DeleteAuthorized token path. Fails (exit 1) if any other path appears.
set -euo pipefail
cd "$(dirname "$0")/.."

# Production source only: drop each file's trailing `#[cfg(test)] mod ...`
# blocks and the test-only files.
prod() {
  for f in $(git ls-files 'src/*.rs' 'src/**/*.rs' | grep -v '_tests\.rs$'); do
    awk -v F="$f" '
      /^#\[cfg\(test\)\]$/ { pending=1; next }
      pending && /^(pub(\(crate\))? )?mod / { skip=1 }
      { pending=0 }
      skip && /^}$/ { skip=0; next }
      !skip { print F ":" FNR ":" $0 }
    ' "$f"
  done
}

fail=0
check() { # name, regex, allowed-file-regex, expected-count (or "any")
  local name="$1" re="$2" allow="$3" want="$4"
  local hits bad n
  hits=$(prod | grep -E "$re" || true)
  bad=$(printf '%s\n' "$hits" | grep -v '^$' | grep -Ev "^($allow):" || true)
  n=$(printf '%s\n' "$hits" | grep -c -v '^$' || true)
  if [[ -n "$bad" ]]; then
    echo "FAIL $name: found outside $allow:"; echo "$bad"; fail=1
  elif [[ "$want" != any && "$n" != "$want" ]]; then
    echo "FAIL $name: expected $want production hits, found $n:"; echo "$hits"; fail=1
  else
    echo "ok   $name ($n)"
  fi
}

# The transport call that mutates records: the &mut forwarding impl, the
# private single-record sender (uploaded HEICs), the private batch sender
# behind the authorized API, and one #[cfg(test)] wire-test sender.
check "records/modify calls" '\.post_records_modify\(' 'src/upload\.rs' 4
# Delete payload builders: only the private senders.
check "delete payload builders" 'cloudkit_delete(_batch)?_payload\(' 'src/upload\.rs' any
# The public original-delete API takes the authorized batch.
check "authorized original-delete API" 'batch: &crate::delete_authority::AuthorizedDeleteBatch' 'src/upload\.rs' 1
# Unchecked senders are private.
check "unchecked senders private" 'pub(\(crate\))? fn (send_delete_batch|delete_single_record)_' 'NONE' 0
# Tokens are only built in their modules.
check "tokens built only in their modules" '(DeleteAuthorized|AuthorizedDeleteBatch|MirrorOnNas|RemoteHeicLive|LiveWitnesses|UploadedHeicDeleteTarget) \{' 'src/delete_authority\.rs|src/upload\.rs|src/monitor\.rs' any
# The single constructor, in prevalidate_approved_original_delete.
check "PrevalidatedDelete built only in workflow" ':[0-9]+:\s*(Ok\()?PrevalidatedDelete \{$|= PrevalidatedDelete \{$' 'src/workflow\.rs' 1
check "AuthorizedDeleteBatch::new callers" 'AuthorizedDeleteBatch::new\(' 'src/monitor\.rs|src/cli\.rs' 2
check "DeleteAuthorized::authorize callers" 'DeleteAuthorized::authorize\(' 'src/monitor\.rs|src/cli\.rs' 2
check "uploaded-HEIC target from hash-resolved record" 'from_hash_resolved_uploaded_heic\(' 'src/upload\.rs|src/legacy_upload_migration/apply\.rs' 2
# Old unchecked public entry points are gone.
check "no legacy delete entry points" 'fn (delete_original|delete_originals_batch|delete_cpl_asset)\(' 'NONE' 0

exit $fail
