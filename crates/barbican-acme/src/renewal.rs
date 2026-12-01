//! ARI planning for the currently installed certificate.
use crate::{Error, issuance::leaf};
use instant_acme::{Account, CertificateIdentifier};
use serde::Serialize;

const FALLBACK_LEAD: i64 = 30 * 24 * 3600;
const RETRY_SECONDS: u64 = 6 * 3600;

/// Source of a certificate's renewal schedule.
#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleSource {
    /// Renewal time picked in the window from the issuing CA.
    Ari,
    /// No usable window was available. Apply the local expiry threshold.
    Expiry,
}

/// Absolute UTC timestamps use seconds since the Unix epoch.
#[derive(Serialize)]
pub struct RenewalPlan {
    /// Earliest planned attempt, or the current time if renewal is due.
    pub renew_at: i64,
    /// Seconds before checking the current certificate's window again.
    /// An expired leaf needs replacement and must not be queried again.
    pub recheck_after: Option<u64>,
    /// Whether this schedule used an ARI window.
    pub source: ScheduleSource,
}

/// Check the active leaf's renewal information and select a time in the CA window.
/// Call only for the currently installed certificate, never for a replaced one.
///
/// # Errors
/// Returns an error for malformed certificate input or unavailable local randomness.
/// Unavailable or unusable CA information uses the local 30-day expiry policy.
pub async fn renewal_plan(account: &Account, chain: &str, now: i64) -> Result<RenewalPlan, Error> {
    let der = leaf(chain)?;
    let (_, parsed) = x509_parser::parse_x509_certificate(&der)
        .map_err(|_| Error::Invalid("invalid installed certificate"))?;
    let expiry = parsed.validity().not_after.timestamp();
    let fallback = RenewalPlan {
        renew_at: expiry.saturating_sub(FALLBACK_LEAD).max(now),
        recheck_after: (now < expiry).then_some(RETRY_SECONDS),
        source: ScheduleSource::Expiry,
    };
    if now >= expiry {
        return Ok(fallback);
    }
    let Ok(id) = CertificateIdentifier::try_from(&der) else {
        return Ok(fallback);
    };
    let Ok((info, retry)) = account.renewal_info(&id).await else {
        return Ok(fallback);
    };
    let start = info.suggested_window.start.unix_timestamp();
    let end = info.suggested_window.end.unix_timestamp().min(expiry);
    let Some(width) = end
        .checked_sub(start)
        .and_then(|n| u64::try_from(n).ok())
        .filter(|n| *n > 0)
    else {
        return Ok(fallback);
    };
    // Rejection sampling gives each whole second in the window equal probability.
    let offset = loop {
        let mut bytes = [0; 8];
        aws_lc_rs::rand::fill(&mut bytes)
            .map_err(|_| Error::Invalid("renewal scheduling entropy unavailable"))?;
        let sample = u64::from_ne_bytes(bytes);
        if sample >= width.wrapping_neg() % width {
            break sample % width;
        }
    };
    Ok(RenewalPlan {
        renew_at: start.saturating_add_unsigned(offset).max(now),
        recheck_after: Some(retry.as_secs().clamp(60, 86400)),
        source: ScheduleSource::Ari,
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Cached {
    fingerprint: String,
    renew_at: i64,
    refresh_at: i64,
}

pub(super) fn fingerprint(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut hex = String::with_capacity(64);
    for b in digest.as_ref() {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn slot_name(name: &str) -> String {
    format!("ari-{}", &fingerprint(name.as_bytes())[..56])
}

/// Inspect the current leaf's cached renewal time without a network call or local writes.
///
/// # Errors
/// Returns an error if a private cache is unsafe or cannot be read.
pub fn cached_renewal(
    state: &std::path::Path,
    profile: &crate::profile::Profile,
    leaf_sha256: &str,
) -> Result<Option<i64>, Error> {
    profile.validate()?;
    let data =
        crate::store::existing_schedule(state, &profile.directory, &slot_name(&profile.names[0]))?;
    Ok(data
        .and_then(|b| serde_json::from_slice::<Cached>(&b).ok())
        .filter(|record| record.fingerprint == leaf_sha256)
        .map(|record| record.renew_at))
}

/// Get the earliest time for another scheduled check. Keep an ARI selection across
/// process restarts and honor the CA retry interval. A new leaf invalidates the cache.
///
/// # Errors
/// Returns an error on an unsafe cache, invalid certificate, or inaccessible account.
pub async fn next_check(
    state: &std::path::Path,
    profile: &crate::profile::Profile,
    chain: &str,
    now: i64,
) -> Result<(bool, i64), Error> {
    profile.validate()?;
    let slot = crate::store::acquire(state, &profile.directory, &slot_name(&profile.names[0]))?;
    let fingerprint = fingerprint(&leaf(chain)?);
    let cached = crate::store::read(&slot, "schedule.json")?
        .and_then(|b| serde_json::from_slice::<Cached>(&b).ok());
    if let Some(record) = cached.filter(|r| r.fingerprint == fingerprint)
        && (now >= record.renew_at || now < record.refresh_at)
    {
        return Ok((
            now >= record.renew_at,
            record.refresh_at.min(record.renew_at),
        ));
    }
    let account = profile.account(state).await?;
    let plan = renewal_plan(&account, chain, now).await?;
    let refresh_at = now.saturating_add_unsigned(plan.recheck_after.unwrap_or(RETRY_SECONDS));
    let record = Cached {
        fingerprint,
        renew_at: plan.renew_at,
        refresh_at,
    };
    crate::store::publish(
        &slot,
        "schedule.json",
        &serde_json::to_vec(&record).map_err(|_| Error::Invalid("cannot encode ARI cache"))?,
    )?;
    Ok((now >= plan.renew_at, plan.renew_at.min(refresh_at)))
}
