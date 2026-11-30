//! Wire-level tests for the unchecked CloudKit delete senders. These live
//! inside the crate because the senders are private: outside code can only
//! delete through `delete_authority::AuthorizedDeleteBatch`.
#![allow(dead_code)]

use super::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn valid_cloudkit_query_params() -> Vec<Value> {
    vec![
        json!({"name": "clientBuildNumber", "value": "2522Project44"}),
        json!({"name": "clientMasteringNumber", "value": "2522B2"}),
        json!({"name": "clientId", "value": "4f0b58d4-ff9d-4dc5-8f0b-9c4efc4fdb27"}),
        json!({"name": "dsid", "value": "123456789"}),
        json!({"name": "remapEnums", "value": "True"}),
        json!({"name": "getCurrentSyncToken", "value": "True"}),
    ]
}

fn valid_delete_session_json() -> String {
    serde_json::json!({
        "dsid": "123456789",
        "ckdatabasews_url": "https://p140-ckdatabasews.icloud.com:443",
        "cloudkit_query_params": valid_cloudkit_query_params(),
        "cookies": [
            {"name": "X-APPLE-WEBAUTH-TOKEN", "value": "web-auth-token"},
            {"name": "session", "value": "abc123"}
        ]
    })
    .to_string()
}

fn shared_delete_session_json() -> String {
    serde_json::json!({
        "dsid": "123456789",
        "ckdatabasews_url": "https://p140-ckdatabasews.icloud.com:443",
        "database_scope": "shared",
        "zone_id": {
            "zoneName": "SharedSync-ABCDEF123456",
            "ownerRecordName": "_shared-owner"
        },
        "cloudkit_query_params": valid_cloudkit_query_params(),
        "cookies": [
            {"name": "X-APPLE-WEBAUTH-TOKEN", "value": "web-auth-token"},
            {"name": "session", "value": "abc123"}
        ]
    })
    .to_string()
}

fn primary_delete_request(record_name: &str, record_change_tag: &str) -> CloudKitDeleteRequest {
    CloudKitDeleteRequest {
        record_name: record_name.to_string(),
        record_change_tag: record_change_tag.to_string(),
        database_scope: CloudKitDatabaseScope::Private,
        zone_name: "PrimarySync".to_string(),
        owner_record_name: None,
    }
}

#[test]
fn cloudkit_delete_client_posts_records_modify_update_and_confirms_deleted() {
    let session = CloudKitDeleteSession::from_json(&valid_delete_session_json())
        .expect("session should load");
    let mut transport = FakeCloudKitDeleteTransport::success();

    let outcome = CloudKitDeleteClient::new(&mut transport)
        .delete_single_record_unchecked(
            &session,
            &primary_delete_request("CPLAsset-original-123", "change-tag-1"),
        )
        .expect("confirmed CloudKit delete should succeed");

    assert_eq!(outcome.record_name, "CPLAsset-original-123");
    assert_eq!(outcome.record_change_tag, "change-tag-2");
    assert_eq!(transport.payloads.len(), 1);
    assert_eq!(
        transport.payloads[0],
        json!({
            "atomic": true,
            "desiredKeys": ["isDeleted"],
            "operations": [{
                "operationType": "update",
                "record": {
                    "recordName": "CPLAsset-original-123",
                    "recordType": "CPLAsset",
                    "recordChangeTag": "change-tag-1",
                    "fields": {
                        "isDeleted": {"value": 1}
                    }
                }
            }],
            "zoneID": {"zoneName": "PrimarySync"}
        })
    );
}

#[test]
fn cloudkit_delete_client_binds_shared_owner_and_rejects_missing_owner_before_transport() {
    let session = CloudKitDeleteSession::from_json(&shared_delete_session_json())
        .expect("shared session should load");
    let request = CloudKitDeleteRequest {
        record_name: "CPLAsset-original-123".to_string(),
        record_change_tag: "change-tag-1".to_string(),
        database_scope: CloudKitDatabaseScope::Shared,
        zone_name: "SharedSync-ABCDEF123456".to_string(),
        owner_record_name: Some("_shared-owner".to_string()),
    };
    let mut transport = FakeCloudKitDeleteTransport::modify_response(json!({
        "records": [{
            "recordName": "CPLAsset-original-123",
            "recordChangeTag": "change-tag-2",
            "zoneID": {
                "zoneName": "SharedSync-ABCDEF123456",
                "ownerRecordName": "_shared-owner"
            },
            "fields": {"isDeleted": {"value": 1}}
        }]
    }));

    CloudKitDeleteClient::new(&mut transport)
        .delete_single_record_unchecked(&session, &request)
        .expect("matching shared owner should be sent");
    assert_eq!(
        transport.payloads[0]["zoneID"],
        json!({
            "zoneName": "SharedSync-ABCDEF123456",
            "ownerRecordName": "_shared-owner"
        })
    );

    let mut missing_owner = request.clone();
    missing_owner.owner_record_name = None;
    let mut transport = FakeCloudKitDeleteTransport::success();
    let error = CloudKitDeleteClient::new(&mut transport)
        .delete_single_record_unchecked(&session, &missing_owner)
        .expect_err("shared delete without an owner must fail closed");
    assert!(matches!(error, UploadError::InvalidSession(_)));
    assert!(transport.payloads.is_empty());

    let mut wrong_owner = missing_owner;
    wrong_owner.owner_record_name = Some("_wrong-owner".to_string());
    let mut transport = FakeCloudKitDeleteTransport::success();
    let error = CloudKitDeleteClient::new(&mut transport)
        .delete_single_record_unchecked(&session, &wrong_owner)
        .expect_err("delete destination must match the authenticated session owner");
    assert!(matches!(error, UploadError::InvalidSession(_)));
    assert!(transport.payloads.is_empty());

    let mut transport = FakeCloudKitDeleteTransport::modify_response(json!({
        "records": [{
            "recordName": "CPLAsset-original-123",
            "recordChangeTag": "change-tag-2",
            "zoneID": {
                "zoneName": "SharedSync-ABCDEF123456",
                "ownerRecordName": "_wrong-owner"
            },
            "fields": {"isDeleted": {"value": 1}}
        }]
    }));
    let error = CloudKitDeleteClient::new(&mut transport)
        .delete_single_record_unchecked(&session, &request)
        .expect_err("delete response owner must match the request destination");
    assert!(matches!(
        error,
        UploadError::InvalidCloudKitDeleteResponse(_)
    ));

    for response in [
        json!({
            "records": [{
                "recordName": "CPLAsset-original-123",
                "recordChangeTag": "change-tag-2",
                "fields": {"isDeleted": {"value": 1}}
            }]
        }),
        json!({
            "records": [{
                "recordName": "CPLAsset-original-123",
                "recordChangeTag": "change-tag-2",
                "zoneID": {"zoneName": "SharedSync-ABCDEF123456"},
                "fields": {"isDeleted": {"value": 1}}
            }]
        }),
    ] {
        let mut transport = FakeCloudKitDeleteTransport::modify_response(response);
        let error = CloudKitDeleteClient::new(&mut transport)
            .delete_single_record_unchecked(&session, &request)
            .expect_err("shared delete response must include its exact zone owner");
        assert!(matches!(
            error,
            UploadError::InvalidCloudKitDeleteResponse(_)
        ));
    }
}

#[test]
fn cloudkit_private_primary_sync_delete_responses_remain_compatible_without_zone_id() {
    let session = CloudKitDeleteSession::from_json(&valid_delete_session_json())
        .expect("session should load");
    let delete = primary_delete_request("CPLAsset-original-123", "change-tag-1");
    let mut modify_transport = FakeCloudKitDeleteTransport::success();
    CloudKitDeleteClient::new(&mut modify_transport)
        .delete_single_record_unchecked(&session, &delete)
        .expect("private PrimarySync modify response may omit zoneID");

    let request = CloudKitDeleteBatchRequest {
        requests: vec![delete],
    };
    let mut lookup_transport = FakeCloudKitDeleteTransport::lookup_responses_with_downloads(
        vec![json!({
            "records": [{
                "recordName": "CPLAsset-original-123",
                "recordChangeTag": "change-tag-2",
                "fields": {"isDeleted": {"value": true}}
            }]
        })],
        vec![],
    );
    CloudKitDeleteClient::new(&mut lookup_transport)
        .lookup_delete_states(&session, &request)
        .expect("private PrimarySync lookup response may omit zoneID");
}

#[test]
fn cloudkit_private_owner_bound_delete_responses_may_omit_zone_id() {
    let mut session_json: Value =
        serde_json::from_str(&valid_delete_session_json()).expect("session JSON should parse");
    session_json["owner_record_name"] = json!("opaque-private-owner");
    let session = CloudKitDeleteSession::from_json(&session_json.to_string())
        .expect("owner-bound private session should load");
    let mut delete = primary_delete_request("CPLAsset-original-123", "change-tag-1");
    delete.owner_record_name = Some("opaque-private-owner".to_string());

    let mut modify_transport = FakeCloudKitDeleteTransport::success();
    CloudKitDeleteClient::new(&mut modify_transport)
        .delete_single_record_unchecked(&session, &delete)
        .expect("owner-bound private PrimarySync modify response may omit zoneID");
    assert_eq!(
        modify_transport.payloads[0]["zoneID"],
        json!({
            "zoneName": "PrimarySync",
            "ownerRecordName": "opaque-private-owner"
        })
    );

    let request = CloudKitDeleteBatchRequest {
        requests: vec![delete],
    };
    let mut lookup_transport = FakeCloudKitDeleteTransport::lookup_responses_with_downloads(
        vec![json!({
            "records": [{
                "recordName": "CPLAsset-original-123",
                "recordChangeTag": "change-tag-2",
                "fields": {"isDeleted": {"value": true}}
            }]
        })],
        vec![],
    );
    CloudKitDeleteClient::new(&mut lookup_transport)
        .lookup_delete_states(&session, &request)
        .expect("owner-bound private PrimarySync lookup response may omit zoneID");
}

#[test]
fn cloudkit_delete_client_posts_one_records_modify_for_batch_deletes() {
    let session = CloudKitDeleteSession::from_json(&valid_delete_session_json())
        .expect("session should load");
    let mut transport = FakeCloudKitDeleteTransport {
        payloads: Vec::new(),
        query_payloads: Vec::new(),
        lookup_payloads: Vec::new(),
        downloaded_urls: Vec::new(),
        response: json!({
            "records": [
                {
                    "recordName": "CPLAsset-original-123",
                    "recordChangeTag": "change-tag-2",
                    "fields": {"isDeleted": {"value": 1}}
                },
                {
                    "recordName": "CPLAsset-original-456",
                    "recordChangeTag": "change-tag-4",
                    "fields": {"isDeleted": {"value": true}}
                }
            ]
        }),
        query_responses: Vec::new(),
        lookup_responses: Vec::new(),
        resource_bodies: Vec::new(),
    };

    let outcomes = CloudKitDeleteClient::new(&mut transport)
        .send_delete_batch_unchecked(
            &session,
            &CloudKitDeleteBatchRequest {
                requests: vec![
                    primary_delete_request("CPLAsset-original-123", "change-tag-1"),
                    primary_delete_request("CPLAsset-original-456", "change-tag-3"),
                ],
            },
        )
        .expect("batch delete should confirm both records");

    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0].record_name, "CPLAsset-original-123");
    assert_eq!(outcomes[0].record_change_tag, "change-tag-2");
    assert_eq!(outcomes[1].record_name, "CPLAsset-original-456");
    assert_eq!(outcomes[1].record_change_tag, "change-tag-4");
    assert_eq!(transport.payloads.len(), 1);
    assert_eq!(
        transport.payloads[0],
        json!({
            "atomic": true,
            "desiredKeys": ["isDeleted"],
            "operations": [
                {
                    "operationType": "update",
                    "record": {
                        "recordName": "CPLAsset-original-123",
                        "recordType": "CPLAsset",
                        "recordChangeTag": "change-tag-1",
                        "fields": {"isDeleted": {"value": 1}}
                    }
                },
                {
                    "operationType": "update",
                    "record": {
                        "recordName": "CPLAsset-original-456",
                        "recordType": "CPLAsset",
                        "recordChangeTag": "change-tag-3",
                        "fields": {"isDeleted": {"value": 1}}
                    }
                }
            ],
            "zoneID": {"zoneName": "PrimarySync"}
        })
    );
}

#[test]
fn cloudkit_batch_delete_preflight_runs_after_validation_and_payload_construction() {
    let session = CloudKitDeleteSession::from_json(&valid_delete_session_json())
        .expect("session should load");
    let invalid_request = CloudKitDeleteBatchRequest {
        requests: vec![primary_delete_request(" ", "change-tag-1")],
    };
    let invalid_preflight_called = Cell::new(false);
    let mut transport = FakeCloudKitDeleteTransport::success();

    let error = CloudKitDeleteClient::new(&mut transport)
        .send_delete_batch_with_preflight_unchecked(&session, &invalid_request, |_| {
            invalid_preflight_called.set(true);
            Ok::<(), &'static str>(())
        })
        .expect_err("invalid request must fail before preflight");

    assert!(!error.transport_was_called());
    assert!(matches!(
        error,
        CloudKitDeleteBatchSendError::InvalidRequest(UploadError::InvalidCloudKitDeleteRequest(_))
    ));
    assert!(!invalid_preflight_called.get());
    assert!(transport.payloads.is_empty());

    let request = CloudKitDeleteBatchRequest {
        requests: vec![primary_delete_request(
            "CPLAsset-original-123",
            "change-tag-1",
        )],
    };
    let preflight_payload = RefCell::new(None);
    let error = CloudKitDeleteClient::new(&mut transport)
        .send_delete_batch_with_preflight_unchecked(&session, &request, |payload| {
            preflight_payload.replace(Some(payload.clone()));
            Err("stale token")
        })
        .expect_err("preflight rejection must fail before transport");

    assert!(!error.transport_was_called());
    assert!(matches!(
        error,
        CloudKitDeleteBatchSendError::Preflight("stale token")
    ));
    assert_eq!(
        preflight_payload.into_inner(),
        Some(json!({
            "atomic": true,
            "desiredKeys": ["isDeleted"],
            "operations": [{
                "operationType": "update",
                "record": {
                    "recordName": "CPLAsset-original-123",
                    "recordType": "CPLAsset",
                    "recordChangeTag": "change-tag-1",
                    "fields": {"isDeleted": {"value": 1}}
                }
            }],
            "zoneID": {"zoneName": "PrimarySync"}
        }))
    );
    assert!(transport.payloads.is_empty());
}

#[test]
fn cloudkit_batch_delete_successful_preflight_sends_exactly_once() {
    let session = CloudKitDeleteSession::from_json(&valid_delete_session_json())
        .expect("session should load");
    let request = CloudKitDeleteBatchRequest {
        requests: vec![primary_delete_request(
            "CPLAsset-original-123",
            "change-tag-1",
        )],
    };
    let preflight_calls = Cell::new(0);
    let mut transport = FakeCloudKitDeleteTransport::success();

    let outcomes = CloudKitDeleteClient::new(&mut transport)
        .send_delete_batch_with_preflight_unchecked(&session, &request, |_| {
            preflight_calls.set(preflight_calls.get() + 1);
            Ok::<(), &'static str>(())
        })
        .expect("successful preflight should send the batch");

    assert_eq!(preflight_calls.get(), 1);
    assert_eq!(transport.payloads.len(), 1);
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].record_name, "CPLAsset-original-123");
}

#[test]
fn cloudkit_batch_delete_remote_failure_is_distinct_from_unsent_rejection() {
    let session = CloudKitDeleteSession::from_json(&valid_delete_session_json())
        .expect("session should load");
    let request = CloudKitDeleteBatchRequest {
        requests: vec![primary_delete_request(
            "CPLAsset-original-123",
            "change-tag-1",
        )],
    };
    let mut transport = FakeCloudKitDeleteTransport::modify_response(json!({"records": []}));

    let error = CloudKitDeleteClient::new(&mut transport)
        .send_delete_batch_with_preflight_unchecked(&session, &request, |_| {
            Ok::<(), &'static str>(())
        })
        .expect_err("ambiguous modify response must remain a remote failure");

    assert!(error.transport_was_called());
    assert!(matches!(
        error,
        CloudKitDeleteBatchSendError::Remote(UploadError::InvalidCloudKitDeleteResponse(_))
    ));
    assert_eq!(transport.payloads.len(), 1);
}

#[test]
fn cloudkit_delete_client_rejects_partial_batch_delete_confirmation() {
    let session = CloudKitDeleteSession::from_json(&valid_delete_session_json())
        .expect("session should load");
    let mut transport = FakeCloudKitDeleteTransport {
        payloads: Vec::new(),
        query_payloads: Vec::new(),
        lookup_payloads: Vec::new(),
        downloaded_urls: Vec::new(),
        response: json!({
            "records": [
                {
                    "recordName": "CPLAsset-original-123",
                    "recordChangeTag": "change-tag-2",
                    "fields": {"isDeleted": {"value": 1}}
                },
                {
                    "recordName": "CPLAsset-original-456",
                    "recordChangeTag": "change-tag-4",
                    "serverErrorCode": "SERVER_RECORD_CHANGED"
                }
            ]
        }),
        query_responses: Vec::new(),
        lookup_responses: Vec::new(),
        resource_bodies: Vec::new(),
    };

    let error = CloudKitDeleteClient::new(&mut transport)
        .send_delete_batch_unchecked(
            &session,
            &CloudKitDeleteBatchRequest {
                requests: vec![
                    primary_delete_request("CPLAsset-original-123", "change-tag-1"),
                    primary_delete_request("CPLAsset-original-456", "change-tag-3"),
                ],
            },
        )
        .expect_err("partial delete confirmation must fail closed");

    assert!(matches!(
        error,
        UploadError::InvalidCloudKitDeleteResponse(_)
    ));
    assert_eq!(transport.payloads.len(), 1);
}

#[test]
fn cloudkit_delete_client_rejects_empty_identity_before_transport() {
    let session = CloudKitDeleteSession::from_json(&valid_delete_session_json())
        .expect("session should load");
    let mut transport = FakeCloudKitDeleteTransport::success();

    let error = CloudKitDeleteClient::new(&mut transport)
        .delete_single_record_unchecked(
            &session,
            &CloudKitDeleteRequest {
                record_name: " ".to_string(),
                record_change_tag: "change-tag-1".to_string(),
                database_scope: CloudKitDatabaseScope::Private,
                zone_name: "PrimarySync".to_string(),
                owner_record_name: None,
            },
        )
        .expect_err("empty original asset id should fail closed");

    assert!(matches!(
        error,
        UploadError::InvalidCloudKitDeleteRequest(_)
    ));
    assert!(transport.payloads.is_empty());
}

#[test]
fn cloudkit_delete_client_rejects_missing_or_unsuccessful_delete_confirmation() {
    let session = CloudKitDeleteSession::from_json(&valid_delete_session_json())
        .expect("session should load");
    let cases = [
        json!({"records": []}),
        json!({"records": [{"recordName": "CPLAsset-original-123", "recordChangeTag": "change-tag-2"}]}),
        json!({"records": [{"recordName": "CPLAsset-original-123", "recordChangeTag": "change-tag-2", "fields": {"isDeleted": {"value": 0}}}]}),
        json!({"records": [{"recordName": "CPLAsset-original-123", "recordChangeTag": "change-tag-2", "serverErrorCode": "ACCESS_DENIED"}]}),
    ];

    for response in cases {
        let mut transport = FakeCloudKitDeleteTransport {
            payloads: Vec::new(),
            query_payloads: Vec::new(),
            lookup_payloads: Vec::new(),
            downloaded_urls: Vec::new(),
            response,
            query_responses: Vec::new(),
            lookup_responses: Vec::new(),
            resource_bodies: Vec::new(),
        };

        let error = CloudKitDeleteClient::new(&mut transport)
            .delete_single_record_unchecked(
                &session,
                &primary_delete_request("CPLAsset-original-123", "change-tag-1"),
            )
            .expect_err("missing delete confirmation should fail closed");

        assert!(matches!(
            error,
            UploadError::InvalidCloudKitDeleteResponse(_)
        ));
    }
}

#[test]
fn cloudkit_delete_client_deletes_resolved_uploaded_heic_record() {
    let session =
        CloudKitDeleteSession::from_json(&valid_delete_session_json()).expect("session loads");
    let mut transport = FakeCloudKitDeleteTransport {
        payloads: Vec::new(),
        query_payloads: Vec::new(),
        lookup_payloads: Vec::new(),
        downloaded_urls: Vec::new(),
        response: json!({
            "records": [{
                "recordName": "CPLAsset-uploaded-heic-123",
                "recordChangeTag": "tag-2",
                "fields": {"isDeleted": {"value": 1}}
            }]
        }),
        query_responses: Vec::new(),
        lookup_responses: Vec::new(),
        resource_bodies: Vec::new(),
    };

    let outcome = CloudKitDeleteClient::new(&mut transport)
        .delete_single_record_unchecked(
            &session,
            &primary_delete_request("CPLAsset-uploaded-heic-123", "tag-1"),
        )
        .expect("delete should confirm uploaded HEIC record");

    assert_eq!(outcome.record_name, "CPLAsset-uploaded-heic-123");
    assert_eq!(outcome.record_change_tag, "tag-2");
    assert_eq!(
        transport.payloads[0]["operations"][0]["record"]["recordName"],
        "CPLAsset-uploaded-heic-123"
    );
    assert_eq!(
        transport.payloads[0]["operations"][0]["record"]["recordChangeTag"],
        "tag-1"
    );
}

struct FakeCloudKitDeleteTransport {
    payloads: Vec<Value>,
    query_payloads: Vec<Value>,
    lookup_payloads: Vec<Value>,
    downloaded_urls: Vec<String>,
    response: Value,
    query_responses: Vec<Value>,
    lookup_responses: Vec<Value>,
    resource_bodies: Vec<Vec<u8>>,
}

impl FakeCloudKitDeleteTransport {
    fn success() -> Self {
        Self {
            payloads: Vec::new(),
            query_payloads: Vec::new(),
            lookup_payloads: Vec::new(),
            downloaded_urls: Vec::new(),
            response: json!({
                "records": [{
                    "recordName": "CPLAsset-original-123",
                    "recordChangeTag": "change-tag-2",
                    "fields": {
                        "isDeleted": {"value": 1}
                    }
                }]
            }),
            query_responses: Vec::new(),
            lookup_responses: Vec::new(),
            resource_bodies: Vec::new(),
        }
    }

    fn modify_response(response: Value) -> Self {
        Self {
            response,
            ..Self::success()
        }
    }

    fn query_responses(query_responses: Vec<Value>) -> Self {
        Self {
            payloads: Vec::new(),
            query_payloads: Vec::new(),
            lookup_payloads: Vec::new(),
            downloaded_urls: Vec::new(),
            response: json!({"records": []}),
            query_responses,
            lookup_responses: Vec::new(),
            resource_bodies: Vec::new(),
        }
    }

    fn query_responses_with_downloads(
        query_responses: Vec<Value>,
        resource_bodies: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            payloads: Vec::new(),
            query_payloads: Vec::new(),
            lookup_payloads: Vec::new(),
            downloaded_urls: Vec::new(),
            response: json!({"records": []}),
            query_responses,
            lookup_responses: Vec::new(),
            resource_bodies,
        }
    }

    fn lookup_responses_with_downloads(
        lookup_responses: Vec<Value>,
        resource_bodies: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            payloads: Vec::new(),
            query_payloads: Vec::new(),
            lookup_payloads: Vec::new(),
            downloaded_urls: Vec::new(),
            response: json!({"records": []}),
            query_responses: Vec::new(),
            lookup_responses,
            resource_bodies,
        }
    }
}

impl CloudKitDeleteTransport for FakeCloudKitDeleteTransport {
    fn post_records_modify(
        &mut self,
        _session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        self.payloads.push(payload);
        Ok(self.response.clone())
    }

    fn post_records_lookup(
        &mut self,
        _session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        self.lookup_payloads.push(payload);
        Ok(self.lookup_responses.remove(0))
    }
}

impl CloudKitOriginalAssetReadTransport for FakeCloudKitDeleteTransport {
    fn post_records_query(
        &mut self,
        _session: &CloudKitDeleteSession,
        payload: Value,
    ) -> Result<Value, UploadError> {
        self.query_payloads.push(payload);
        Ok(self.query_responses.remove(0))
    }

    fn download_resource(
        &mut self,
        _session: &CloudKitDeleteSession,
        download_url: &url::Url,
        expected_size_bytes: u64,
    ) -> Result<crate::upload::CloudKitResourceDownload, UploadError> {
        self.downloaded_urls.push(download_url.as_str().to_string());
        let bytes = self.resource_bodies.remove(0);
        let size_bytes = bytes.len() as u64;
        if size_bytes != expected_size_bytes {
            return Err(UploadError::CloudKitOriginalAssetDownloadSizeMismatch {
                expected: expected_size_bytes,
                actual: size_bytes,
            });
        }
        Ok(crate::upload::CloudKitResourceDownload {
            sha256: sha256_hex(&bytes),
            size_bytes,
        })
    }
}
