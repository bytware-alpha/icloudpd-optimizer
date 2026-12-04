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

Single-photo hold (Resolve step with a bad asset; `BadNeverDeleted`,
`BadDoesNotBlock`), checked 2026-11-30:
- `MC.cfg` (a2 bad, shares the main lane with a1): 79,075 generated, 15,840
  distinct, depth 35, safety + liveness, no errors.
- `MCAllGood.cfg` (no bad assets): 7,299,503 generated, 1,076,416 distinct,
  depth 45, safety + liveness, no errors.
- `MCLarge.cfg` (4 assets, a2 bad, safety only): 16,234,014 generated,
  2,275,182 distinct, depth 51, no errors.
- `MCBlocking.cfg` (old behavior: one bad asset fails the batch): TLC finds a
  liveness counter-example, as intended.

Earlier-HEIC copy delete (`src/prior_heic.rs`, `workflow delete-prior-heic`),
added 2026-12-03, not yet run against iCloud:
- Kani: `prior_heic::gate` allows iff all 13 links pass (all 2^13 inputs), a
  refusal names a link that really failed, and the stored proofs alone never
  authorize (the three live hash proofs are required).
- `tools/check-delete-paths.sh` unchanged and passing: the command reuses the
  hash-resolved uploaded-HEIC target and sender, no new `records/modify` call.
- TLA+ `tla/PriorHeicDelete.tla`: `MCPriorHeic.cfg` (2 assets, 1 crash)
  12,096 states / 2,836 distinct, depth 12, safety + liveness, no errors;
  `MCPriorHeicLarge.cfg` (3 assets, 2 crashes) 1,254,356 / 197,368, depth 18,
  no errors. `MCPriorHeicGap.cfg` (`RawWaitsForReconcile = FALSE`, today's
  monitor) finds `NoDuplicateAfterRawDelete` violated, as intended: the RAW
  chain alone can delete a RAW while an earlier copy survives in iCloud.

RAW-delete gate for earlier uploads (`delete_authority::ChainLink::EarlierCopyReconciled`),
added 2026-12-03. This makes the monitor match `RawWaitsForReconcile = TRUE`
(`MCPriorHeic.cfg`, `MCPriorHeicLarge.cfg`; re-run, no errors):
- A record with earlier-upload evidence (`prior_upload`,
  `prior_upload_effect_unknown`, `prior_shared_move_effect_unknown`) needs a
  confirmed `prior_heic_delete` or a `prior_heic_absent` proof. Otherwise auto
  approval blocks with `earlier_copy_unreconciled` and the stored precheck in
  `prevalidate_approved_original_delete` refuses.
- Kani: the delete gate now has 9 links (all 2^9 inputs); the unit tests check all 512
  combinations.
- `release-prior-heic-hold` returns a `local_mirror`-held photo to
  `upload_verified` only after a confirmed `prior_heic_delete`. The mirror
  check skips a `<asset>.HEIC` sibling only when its bytes hash to the deleted
  earlier conversion. The sibling is read only and never changed.

Live RAW census (`workflow zone-raw-census`, `stats.raws_in_icloud_live`), added
2026-12-03. This is read only. After each complete visible zone scan, the monitor
also pages the Hidden and Recently Deleted lists and records the RAW-bearing record
counts in `zone-raw-census.json`, which stats publish. `left_in_icloud` counts
manifest rows, not iCloud.
