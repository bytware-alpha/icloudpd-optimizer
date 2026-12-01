# Delete-chain verification

An iCloud delete of a RAW original can only be sent with a `DeleteAuthorized`
token (`src/delete_authority.rs`). This folder and the checks below are how
that is proved and kept true.

| What | How | Run |
| --- | --- | --- |
| The delete gate authorizes iff every link passed (RAW on NAS, HEIC decodes, readback, mirror proof, mirror re-hashed live, zone/owner, 30-day rule, remote HEIC live) | Kani, all 2^8 inputs | `just verify-kani` |
| Any error or ambiguous readback is a hold, never a counted delete | Kani | `just verify-kani` |
| A batch is non-empty, within the cap and CloudKit limit, one zone/owner, no repeats | Kani | `just verify-kani` |
| No other code path builds or sends a delete | `tools/check-delete-paths.sh` (grep) + the type system (private fields, private senders) | `just verify-paths` |
| Per-asset lifecycle across both lanes: retries, holds, reconcile, coalesced batches, partial batch failure, throttling, crash/restart mid-step, network drop, concurrent catch-up mirror | TLA+ (`tla/DeleteChain.tla`), TLC | `just verify-tla` |
| Same rules on the real code | proptest + unit tests | `cargo test` |

TLC safety invariants: no delete without the full chain, no double delete, no
lost asset, count only confirmed deletes, no duplicate NAS file, batches within
cap and one lane. Liveness: every hold is eventually retried or flagged, and
every delete is eventually recorded.

`MC.cfg` (3 assets over both lanes, cap 2, 1 retry, 1 crash): 7,508,287 states
generated, 1,106,688 distinct, depth 46, safety and liveness, no errors.
`MCLarge.cfg` (4 assets over both lanes, cap 2, 2 retries, 1 crash), safety
only: 1,792,652,628 states generated, 197,965,202 distinct, depth 64, complete
search, no errors (TLC, 40 min).

## Video replacement safety

Run `just verify-tla VideoReplacement` for the video replacement model.
It explores one prepared original, two revisions per record, one abstract
grace-period tick, and four readback identities. It checks the final local rehash of the
exact original archive and the readback of the distinct replacement in
the same library. The model assumes a single authenticated backend that
binds the exact upload receipt to the operation ID and uses active
revisions to identify immutable bytes. It abstracts the final local
checks and the backend's atomic active revision checks and move to
Recently Deleted as one step. The archive check covers the bytes at
dispatch. Later changes to the archive are outside that guarantee.
The model includes missing, corrupt, and ambiguous evidence, including
changes after authorization. Each preparation allows one send, and
confirmation requires a separate lookup of the exact original revision.

Run `cargo test --locked` for the local harness. TLC checks the finite
protocol model, and the emulator exercises client behavior against local
fixtures. Apple Photos and CloudKit compatibility require separate live
verification.
