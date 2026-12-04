//! The only way to build an iCloud delete of a RAW original.
//!
//! A delete request can only be sent through
//! [`crate::upload::CloudKitDeleteClient::delete_originals_batch_with_preflight`],
//! which takes an [`AuthorizedDeleteBatch`]. That batch can only be built from
//! [`DeleteAuthorized`] tokens, and a token can only be built here, from:
//!
//! * a [`PrevalidatedDelete`] (built only by
//!   `workflow::prevalidate_approved_original_delete`, which re-proves the RAW
//!   on the NAS live and validates every stored proof),
//! * a [`MirrorOnNas`] witness (the HEIC on the NAS re-hashed live), and
//! * a [`RemoteHeicLive`] witness (the uploaded HEIC downloaded from iCloud
//!   and hash-matched, moments before the delete).
//!
//! Every link of the chain is recorded in a [`ChainChecks`] and the single
//! decision point is [`gate`], which is model-checked with Kani (see the
//! `kani_proofs` module) and property-tested. None of these types can be
//! built outside this module or `workflow`, so skipping a check does not
//! compile. `tools/check-delete-paths.sh` checks that no other code builds a
//! delete payload or calls `records/modify` for a delete.

use crate::upload::{
    CLOUDKIT_RECORDS_MODIFY_MAX_OPERATIONS, CloudKitDeleteBatchRequest, CloudKitLibraryDestination,
    CloudKitUploadedHeicAsset,
};
use crate::workflow::{PrevalidatedDelete, WorkflowError};

/// One link of the pre-delete chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainLink {
    /// The RAW is on the NAS and its fingerprint and SHA-256 match, live.
    RawOnNas,
    /// The HEIC was converted with the current recipe and decodes and
    /// matches visually (heif info, metadata, visual content and match).
    HeicDecodes,
    /// The uploaded HEIC was read back from iCloud with a hash match.
    ReadbackVerified,
    /// The stored mirror proof matches the uploaded HEIC hash and size.
    MirrorProof,
    /// The HEIC on the NAS was re-hashed just now and still matches.
    MirrorLive,
    /// The original and the upload are in the same zone and owner.
    DestinationMatch,
    /// The source is older than the configured minimum age (30 days).
    AgeRule,
    /// A photo with an earlier upload of unknown outcome had its earlier
    /// HEIC copy deleted (confirmed) or proven absent (`prior_heic`).
    EarlierCopyReconciled,
    /// The uploaded HEIC was downloaded from iCloud just now with a hash match.
    RemoteHeicLive,
}

/// Results of every link, true only when that check returned success.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChainChecks {
    pub raw_on_nas: bool,
    pub heic_decodes: bool,
    pub readback_verified: bool,
    pub mirror_proof: bool,
    pub mirror_live: bool,
    pub destination_match: bool,
    pub age_rule: bool,
    pub earlier_copy_reconciled: bool,
    pub remote_heic_live: bool,
}

/// The decision of [`gate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gate {
    Authorized,
    /// The first link that did not pass.
    Refused(ChainLink),
}

/// The single delete decision. Authorized if and only if every link passed.
pub const fn gate(checks: ChainChecks) -> Gate {
    if !checks.raw_on_nas {
        Gate::Refused(ChainLink::RawOnNas)
    } else if !checks.heic_decodes {
        Gate::Refused(ChainLink::HeicDecodes)
    } else if !checks.readback_verified {
        Gate::Refused(ChainLink::ReadbackVerified)
    } else if !checks.mirror_proof {
        Gate::Refused(ChainLink::MirrorProof)
    } else if !checks.mirror_live {
        Gate::Refused(ChainLink::MirrorLive)
    } else if !checks.destination_match {
        Gate::Refused(ChainLink::DestinationMatch)
    } else if !checks.age_rule {
        Gate::Refused(ChainLink::AgeRule)
    } else if !checks.earlier_copy_reconciled {
        Gate::Refused(ChainLink::EarlierCopyReconciled)
    } else if !checks.remote_heic_live {
        Gate::Refused(ChainLink::RemoteHeicLive)
    } else {
        Gate::Authorized
    }
}

/// The stored-proof links, as established by `prevalidate_approved_original_delete`.
/// The two live links are added by the witnesses below.
pub(crate) const fn stored_links_pass(checks: ChainChecks) -> bool {
    checks.raw_on_nas
        && checks.heic_decodes
        && checks.readback_verified
        && checks.mirror_proof
        && checks.destination_match
        && checks.age_rule
        && checks.earlier_copy_reconciled
}

fn refused(asset_id: &str, link: ChainLink) -> WorkflowError {
    WorkflowError::DeleteNotSafe {
        asset_id: asset_id.to_string(),
        reason: match link {
            ChainLink::RawOnNas => "delete refused: RAW on NAS did not match",
            ChainLink::HeicDecodes => "delete refused: HEIC verification did not pass",
            ChainLink::ReadbackVerified => "delete refused: no matching iCloud readback",
            ChainLink::MirrorProof => "delete refused: mirror proof does not match the upload",
            ChainLink::MirrorLive => "delete refused: the HEIC on the NAS is missing or changed",
            ChainLink::DestinationMatch => "delete refused: zone or owner mismatch",
            ChainLink::AgeRule => "delete refused: source is younger than the minimum age",
            ChainLink::EarlierCopyReconciled => {
                "delete refused: an earlier HEIC copy may still be in iCloud"
            }
            ChainLink::RemoteHeicLive => "delete refused: the uploaded HEIC is not live in iCloud",
        },
    }
}

/// The HEIC on the NAS was re-read just now: a regular file (not a symlink)
/// whose size and SHA-256 match the uploaded HEIC.
#[derive(Debug)]
pub struct MirrorOnNas {
    asset_id: String,
}

impl MirrorOnNas {
    pub fn recheck(prevalidated: &PrevalidatedDelete) -> Result<Self, WorkflowError> {
        let asset_id = prevalidated.asset_id();
        let proof = prevalidated.mirror_proof()?;
        let path = &proof.icloudpd_download_path;
        let matches = std::fs::symlink_metadata(path)
            .ok()
            .filter(|metadata| metadata.file_type().is_file())
            .filter(|metadata| metadata.len() == proof.size_bytes)
            .and_then(|_| crate::nas_index::sha256_file(path).ok())
            .is_some_and(|sha| sha.eq_ignore_ascii_case(&proof.uploaded_heic_sha256));
        if matches {
            Ok(Self {
                asset_id: asset_id.to_string(),
            })
        } else {
            Err(refused(asset_id, ChainLink::MirrorLive))
        }
    }

    /// Test-only witness for fixtures without a real NAS file.
    #[cfg(test)]
    pub(crate) fn for_test(prevalidated: &PrevalidatedDelete) -> Self {
        Self {
            asset_id: prevalidated.asset_id().to_string(),
        }
    }
}

/// Both live witnesses, gathered right before the delete.
#[derive(Debug)]
pub struct LiveWitnesses {
    pub mirror: MirrorOnNas,
    pub remote: RemoteHeicLive,
}

impl LiveWitnesses {
    #[cfg(test)]
    pub(crate) fn for_test(prevalidated: &PrevalidatedDelete) -> Self {
        Self {
            mirror: MirrorOnNas::for_test(prevalidated),
            remote: RemoteHeicLive::for_test(prevalidated),
        }
    }
}

/// The uploaded HEIC for this asset was just downloaded from iCloud and its
/// SHA-256 matched (`resolve_uploaded_heic_asset` only returns on a match).
#[derive(Debug)]
pub struct RemoteHeicLive {
    asset_id: String,
}

impl RemoteHeicLive {
    pub fn from_resolved(
        prevalidated: &PrevalidatedDelete,
        resolved: &CloudKitUploadedHeicAsset,
    ) -> Result<Self, WorkflowError> {
        let asset_id = prevalidated.asset_id();
        let upload_sha = prevalidated.uploaded_heic_sha256()?;
        if resolved.record_name == prevalidated.uploaded_heic_asset_id()
            && resolved
                .matched_heic_sha256
                .eq_ignore_ascii_case(&upload_sha)
        {
            Ok(Self {
                asset_id: asset_id.to_string(),
            })
        } else {
            Err(refused(asset_id, ChainLink::RemoteHeicLive))
        }
    }

    /// Test-only witness for fakes whose transport does not serve HEIC bytes.
    #[cfg(test)]
    pub(crate) fn for_test(prevalidated: &PrevalidatedDelete) -> Self {
        Self {
            asset_id: prevalidated.asset_id().to_string(),
        }
    }
}

/// Permission to delete exactly one RAW original. Only [`DeleteAuthorized::authorize`]
/// builds one, and only when [`gate`] says every link passed.
#[must_use = "an authorized delete must be sent or dropped explicitly"]
#[derive(Debug)]
pub struct DeleteAuthorized {
    prevalidated: PrevalidatedDelete,
    checks: ChainChecks,
}

impl DeleteAuthorized {
    pub fn authorize(
        prevalidated: PrevalidatedDelete,
        mirror: MirrorOnNas,
        remote: RemoteHeicLive,
    ) -> Result<Self, WorkflowError> {
        let asset_id = prevalidated.asset_id().to_string();
        let mut checks = prevalidated.chain_checks();
        checks.mirror_live = mirror.asset_id == asset_id;
        checks.remote_heic_live = remote.asset_id == asset_id;
        match gate(checks) {
            Gate::Authorized => Ok(Self {
                prevalidated,
                checks,
            }),
            Gate::Refused(link) => Err(refused(&asset_id, link)),
        }
    }

    /// Test-only: authorize with a test remote witness and no NAS re-read,
    /// for fakes without real files.
    #[cfg(test)]
    pub(crate) fn authorize_for_test(prevalidated: PrevalidatedDelete) -> Self {
        let mut checks = prevalidated.chain_checks();
        checks.mirror_live = true;
        checks.remote_heic_live = true;
        assert_eq!(gate(checks), Gate::Authorized);
        Self {
            prevalidated,
            checks,
        }
    }

    pub fn prevalidated(&self) -> &PrevalidatedDelete {
        &self.prevalidated
    }

    pub fn checks(&self) -> ChainChecks {
        self.checks
    }

    pub fn into_prevalidated(self) -> PrevalidatedDelete {
        self.prevalidated
    }

    fn destination(&self) -> CloudKitLibraryDestination {
        let request = self.prevalidated.request();
        CloudKitLibraryDestination {
            database_scope: request.database_scope,
            zone_name: request.zone_name.clone(),
            owner_record_name: request.owner_record_name.clone(),
        }
    }
}

/// One CloudKit delete request built only from authorized deletes in one zone.
#[derive(Debug)]
pub struct AuthorizedDeleteBatch {
    request: CloudKitDeleteBatchRequest,
}

/// Why a batch could not be built.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchRefusal {
    Empty,
    TooMany,
    MixedDestinations,
    DuplicateRecord,
}

/// Pure batch rule (Kani-proved): non-empty, at most `cap` (never more than
/// the CloudKit limit), one destination, no record twice.
pub fn batch_rule(
    len: usize,
    cap: usize,
    same_destination: bool,
    distinct: bool,
) -> Result<(), BatchRefusal> {
    if len == 0 {
        Err(BatchRefusal::Empty)
    } else if len > cap.min(CLOUDKIT_RECORDS_MODIFY_MAX_OPERATIONS) {
        Err(BatchRefusal::TooMany)
    } else if !same_destination {
        Err(BatchRefusal::MixedDestinations)
    } else if !distinct {
        Err(BatchRefusal::DuplicateRecord)
    } else {
        Ok(())
    }
}

impl AuthorizedDeleteBatch {
    pub fn new(items: &[&DeleteAuthorized], cap: usize) -> Result<Self, BatchRefusal> {
        let same_destination = items
            .first()
            .map(|first| {
                let destination = first.destination();
                items.iter().all(|item| item.destination() == destination)
            })
            .unwrap_or(true);
        let mut names = items
            .iter()
            .map(|item| item.prevalidated.request().record_name.as_str())
            .collect::<Vec<_>>();
        names.sort_unstable();
        let distinct = names.windows(2).all(|pair| pair[0] != pair[1]);
        batch_rule(items.len(), cap, same_destination, distinct)?;
        Ok(Self {
            request: CloudKitDeleteBatchRequest {
                requests: items
                    .iter()
                    .map(|item| item.prevalidated.request().clone())
                    .collect(),
            },
        })
    }

    pub fn request(&self) -> &CloudKitDeleteBatchRequest {
        &self.request
    }

    pub fn len(&self) -> usize {
        self.request.requests.len()
    }

    pub fn is_empty(&self) -> bool {
        self.request.requests.is_empty()
    }
}

/// What the readback says about one record after a delete request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModifyResult {
    /// The modify response reported this record deleted.
    Reported,
    /// The modify failed or was ambiguous; a lookup confirmed it deleted.
    LookupConfirmed,
    /// The modify failed or was ambiguous; the lookup did not confirm it.
    Unconfirmed,
    /// No usable response and no usable lookup.
    Unknown,
}

/// The independent Recently Deleted readback for one record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecentlyDeletedResult {
    Proven,
    Missing,
    LookupFailed,
}

/// What happens to the record in our books.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CountDecision {
    /// Recorded as deleted and counted in stats.
    Count,
    /// Held for reconcile/review; never counted.
    Hold,
}

/// The single counting decision (Kani-proved): a delete is counted only when
/// the delete was confirmed and Recently Deleted independently proves it.
/// Everything else is a hold.
pub const fn count_decision(
    modify: ModifyResult,
    readback: RecentlyDeletedResult,
) -> CountDecision {
    match (modify, readback) {
        (ModifyResult::Reported | ModifyResult::LookupConfirmed, RecentlyDeletedResult::Proven) => {
            CountDecision::Count
        }
        _ => CountDecision::Hold,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_checks() -> ChainChecks {
        ChainChecks {
            raw_on_nas: kani::any(),
            heic_decodes: kani::any(),
            readback_verified: kani::any(),
            mirror_proof: kani::any(),
            mirror_live: kani::any(),
            destination_match: kani::any(),
            age_rule: kani::any(),
            earlier_copy_reconciled: kani::any(),
            remote_heic_live: kani::any(),
        }
    }

    /// The delete gate authorizes if and only if every link passed.
    #[kani::proof]
    fn gate_authorizes_exactly_the_full_chain() {
        let checks = any_checks();
        let all = checks.raw_on_nas
            && checks.heic_decodes
            && checks.readback_verified
            && checks.mirror_proof
            && checks.mirror_live
            && checks.destination_match
            && checks.age_rule
            && checks.earlier_copy_reconciled
            && checks.remote_heic_live;
        assert_eq!(gate(checks) == Gate::Authorized, all);
    }

    /// Each single failing link is reported as that link.
    #[kani::proof]
    fn gate_names_the_first_failed_link() {
        let checks = any_checks();
        if let Gate::Refused(link) = gate(checks) {
            let failed = match link {
                ChainLink::RawOnNas => !checks.raw_on_nas,
                ChainLink::HeicDecodes => checks.raw_on_nas && !checks.heic_decodes,
                ChainLink::ReadbackVerified => {
                    checks.raw_on_nas && checks.heic_decodes && !checks.readback_verified
                }
                ChainLink::MirrorProof => {
                    checks.raw_on_nas
                        && checks.heic_decodes
                        && checks.readback_verified
                        && !checks.mirror_proof
                }
                ChainLink::MirrorLive => stored_links_pass_prefix(checks, 4) && !checks.mirror_live,
                ChainLink::DestinationMatch => {
                    stored_links_pass_prefix(checks, 5) && !checks.destination_match
                }
                ChainLink::AgeRule => stored_links_pass_prefix(checks, 6) && !checks.age_rule,
                ChainLink::EarlierCopyReconciled => {
                    stored_links_pass_prefix(checks, 7) && !checks.earlier_copy_reconciled
                }
                ChainLink::RemoteHeicLive => {
                    stored_links_pass_prefix(checks, 8) && !checks.remote_heic_live
                }
            };
            assert!(failed);
        }
    }

    fn stored_links_pass_prefix(c: ChainChecks, n: usize) -> bool {
        let links = [
            c.raw_on_nas,
            c.heic_decodes,
            c.readback_verified,
            c.mirror_proof,
            c.mirror_live,
            c.destination_match,
            c.age_rule,
            c.earlier_copy_reconciled,
        ];
        let mut i = 0;
        while i < n {
            if !links[i] {
                return false;
            }
            i += 1;
        }
        true
    }

    /// The stored-link precheck never passes when a stored link failed.
    #[kani::proof]
    fn stored_precheck_needs_every_stored_link() {
        let checks = any_checks();
        if stored_links_pass(checks) {
            assert!(checks.raw_on_nas && checks.heic_decodes && checks.readback_verified);
            assert!(checks.mirror_proof && checks.destination_match && checks.age_rule);
            assert!(checks.earlier_copy_reconciled);
        }
    }

    fn any_modify() -> ModifyResult {
        match kani::any::<u8>() % 4 {
            0 => ModifyResult::Reported,
            1 => ModifyResult::LookupConfirmed,
            2 => ModifyResult::Unconfirmed,
            _ => ModifyResult::Unknown,
        }
    }

    fn any_readback() -> RecentlyDeletedResult {
        match kani::any::<u8>() % 3 {
            0 => RecentlyDeletedResult::Proven,
            1 => RecentlyDeletedResult::Missing,
            _ => RecentlyDeletedResult::LookupFailed,
        }
    }

    /// Any error or ambiguous readback is a hold, never a counted delete.
    #[kani::proof]
    fn ambiguity_is_always_a_hold() {
        let modify = any_modify();
        let readback = any_readback();
        let decision = count_decision(modify, readback);
        if readback != RecentlyDeletedResult::Proven
            || matches!(modify, ModifyResult::Unconfirmed | ModifyResult::Unknown)
        {
            assert_eq!(decision, CountDecision::Hold);
        }
        if decision == CountDecision::Count {
            assert_eq!(readback, RecentlyDeletedResult::Proven);
        }
    }

    /// A batch is never empty, never over the cap or the CloudKit limit,
    /// never mixes destinations and never repeats a record.
    #[kani::proof]
    fn batch_rule_enforces_cap_and_one_destination() {
        let len: usize = kani::any();
        let cap: usize = kani::any();
        let same: bool = kani::any();
        let distinct: bool = kani::any();
        if batch_rule(len, cap, same, distinct).is_ok() {
            assert!(len >= 1);
            assert!(len <= cap);
            assert!(len <= CLOUDKIT_RECORDS_MODIFY_MAX_OPERATIONS);
            assert!(same && distinct);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const ALL_LINKS: u16 = (1 << 9) - 1;

    fn checks_from(bits: u16) -> ChainChecks {
        ChainChecks {
            raw_on_nas: bits & 1 != 0,
            heic_decodes: bits & 2 != 0,
            readback_verified: bits & 4 != 0,
            mirror_proof: bits & 8 != 0,
            mirror_live: bits & 16 != 0,
            destination_match: bits & 32 != 0,
            age_rule: bits & 64 != 0,
            remote_heic_live: bits & 128 != 0,
            earlier_copy_reconciled: bits & 256 != 0,
        }
    }

    #[test]
    fn every_one_of_the_512_combinations_is_decided_correctly() {
        for bits in 0..=ALL_LINKS {
            assert_eq!(
                gate(checks_from(bits)) == Gate::Authorized,
                bits == ALL_LINKS
            );
        }
    }

    #[test]
    fn an_unreconciled_earlier_copy_alone_refuses_the_delete() {
        let checks = checks_from(ALL_LINKS & !256);
        assert_eq!(
            gate(checks),
            Gate::Refused(ChainLink::EarlierCopyReconciled)
        );
        assert!(!stored_links_pass(checks));
    }

    proptest! {
        #[test]
        fn only_the_full_chain_is_authorized(bits in 0u16..=ALL_LINKS) {
            prop_assert_eq!(gate(checks_from(bits)) == Gate::Authorized, bits == ALL_LINKS);
        }

        #[test]
        fn counted_only_with_a_proven_readback(m in 0u8..4, r in 0u8..3) {
            let modify = [ModifyResult::Reported, ModifyResult::LookupConfirmed,
                          ModifyResult::Unconfirmed, ModifyResult::Unknown][m as usize];
            let readback = [RecentlyDeletedResult::Proven, RecentlyDeletedResult::Missing,
                            RecentlyDeletedResult::LookupFailed][r as usize];
            let counted = count_decision(modify, readback) == CountDecision::Count;
            prop_assert_eq!(counted, m < 2 && r == 0);
        }

        #[test]
        fn batches_respect_cap_and_limit(len in 0usize..400, cap in 0usize..400,
                                         same in any::<bool>(), distinct in any::<bool>()) {
            let ok = batch_rule(len, cap, same, distinct).is_ok();
            prop_assert_eq!(ok, len >= 1 && len <= cap.min(CLOUDKIT_RECORDS_MODIFY_MAX_OPERATIONS) && same && distinct);
        }
    }
}
