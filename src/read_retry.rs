//! Retry for read-only CloudKit queries in the shared-placement step.
//!
//! The shared upload step searches both zones for the exact HEIC before and
//! after it places it, and reads the placed HEIC back. About a fifth of those
//! searches failed on a transient HTTP 409 during `records_query`, which threw
//! away the whole upload attempt. These calls only read, so retrying them with
//! a short backoff is safe and changes no answer: each retry is a fresh query,
//! and anything that still fails after the last retry is returned unchanged
//! (and so still holds the asset). Mutations (upload, move) are never retried.
//! Each upload keeps searching on its own, in parallel with the others.

use crate::upload::UploadError;
use std::time::Duration;

/// Backoff before each retry of a transient read error.
pub const RETRY_BACKOFF: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(12),
];

/// True for HTTP statuses that a read-only query may safely retry.
pub fn transient_read_error(error: &UploadError) -> bool {
    matches!(
        error,
        UploadError::UploadHttpStatus {
            status: 409 | 429 | 500 | 502 | 503 | 504,
            ..
        }
    )
}

/// Run a read-only operation, retrying transient HTTP errors with backoff.
pub fn retry_read<T>(
    backoff: &[Duration],
    sleep: &mut dyn FnMut(Duration),
    mut op: impl FnMut() -> Result<T, UploadError>,
) -> Result<T, UploadError> {
    let mut attempt = 0usize;
    loop {
        match op() {
            Err(error) if transient_read_error(&error) && attempt < backoff.len() => {
                sleep(backoff[attempt]);
                attempt += 1;
            }
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http(status: u16) -> UploadError {
        UploadError::UploadHttpStatus {
            operation: "records_query",
            status,
        }
    }

    #[test]
    fn transient_errors_are_retried_with_backoff_then_the_answer_is_returned() {
        let mut script = vec![Err(http(409)), Err(http(503)), Ok(7u32)].into_iter();
        let mut calls = 0;
        let mut slept = Vec::new();
        let mut sleep = |d: Duration| slept.push(d);
        let result = retry_read(&RETRY_BACKOFF, &mut sleep, || {
            calls += 1;
            script.next().unwrap()
        });
        assert_eq!(result.unwrap(), 7);
        assert_eq!(calls, 3);
        assert_eq!(slept, RETRY_BACKOFF[..2].to_vec());
    }

    #[test]
    fn non_transient_errors_are_never_retried() {
        for status in [400u16, 401, 403, 404] {
            let mut calls = 0;
            let mut sleep = |_d: Duration| panic!("must not sleep");
            let error = retry_read::<u32>(&RETRY_BACKOFF, &mut sleep, || {
                calls += 1;
                Err(http(status))
            })
            .unwrap_err();
            assert!(
                matches!(error, UploadError::UploadHttpStatus { status: s, .. } if s == status)
            );
            assert_eq!(calls, 1);
        }
        let mut calls = 0;
        let mut sleep = |_d: Duration| panic!("must not sleep");
        let error = retry_read::<u32>(&RETRY_BACKOFF, &mut sleep, || {
            calls += 1;
            Err(UploadError::InvalidPhotosUploadResponse("hold"))
        })
        .unwrap_err();
        assert!(matches!(
            error,
            UploadError::InvalidPhotosUploadResponse("hold")
        ));
        assert_eq!(calls, 1);
    }

    #[test]
    fn retries_are_bounded_then_the_last_error_is_returned() {
        let mut calls = 0;
        let mut slept = Vec::new();
        let mut sleep = |d: Duration| slept.push(d);
        let error = retry_read::<u32>(&RETRY_BACKOFF, &mut sleep, || {
            calls += 1;
            Err(http(409))
        })
        .unwrap_err();
        assert!(matches!(
            error,
            UploadError::UploadHttpStatus { status: 409, .. }
        ));
        assert_eq!(calls, RETRY_BACKOFF.len() + 1);
        assert_eq!(slept, RETRY_BACKOFF.to_vec());
    }

    #[test]
    fn every_transient_status_is_retried() {
        for status in [409u16, 429, 500, 502, 503, 504] {
            assert!(transient_read_error(&http(status)), "{status}");
        }
    }
}
