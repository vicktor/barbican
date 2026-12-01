//! Keep DNS mutations alive across order cancellation and remove them before finalizing.
use super::{Cloudflare, Record};
use crate::{Certificate, Error, KeyType, issuance};
use instant_acme::{Account, ChallengeType};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

struct Challenge {
    name: String,
    value: String,
    reply: oneshot::Sender<Result<(), Error>>,
}

impl Cloudflare {
    /// Issue or renew a certificate with zone-scoped DNS-01 authorization.
    /// The provider cleans up owned records before submitting the CSR. A caller
    /// that cancels should keep the runtime alive while DNS cleanup completes.
    ///
    /// # Errors
    /// Returns an error on zone mismatch, API failure, propagation timeout,
    /// failed cleanup, or a rejected ACME order.
    pub async fn issue(
        &self,
        account: &Account,
        domains: &[String],
        key: KeyType,
        predecessor: Option<&str>,
    ) -> Result<Certificate, Error> {
        let names = issuance::names(domains, true)?;
        for name in &names {
            self.owner(name)?;
        }
        let previous = issuance::replacement_id(predecessor)?;
        let (send, receive) = mpsc::channel(1);
        let provider = self.clone();
        let cleanup = tokio::spawn(async move { provider.manage(receive).await });
        let result = tokio::time::timeout(
            Duration::from_secs(300),
            issuance::authorize(
                account,
                &names,
                ChallengeType::Dns01,
                previous,
                async |name, _token, auth| {
                    let (reply, result) = oneshot::channel();
                    send.send(Challenge {
                        name,
                        value: auth.dns_value(),
                        reply,
                    })
                    .await
                    .map_err(|_| Error::Remote("DNS provider stopped"))?;
                    result
                        .await
                        .map_err(|_| Error::Remote("DNS provider stopped"))?
                },
            ),
        )
        .await;
        drop(send);
        cleanup
            .await
            .map_err(|_| Error::Remote("DNS cleanup interrupted"))??;
        let order = result.map_err(|_| Error::Remote("DNS order deadline"))??;
        tokio::time::timeout(
            Duration::from_secs(180),
            issuance::finalize(order, &names, key),
        )
        .await
        .map_err(|_| Error::Remote("finalization deadline"))?
    }

    async fn manage(&self, mut receive: mpsc::Receiver<Challenge>) -> Result<(), Error> {
        let mut records = Vec::<Record>::new();
        while let Some(challenge) = receive.recv().await {
            if challenge.reply.is_closed() {
                continue;
            }
            let result = match self.create(&challenge.name, &challenge.value).await {
                Err(error) => Err(error),
                Ok(record) => {
                    let result = if challenge.reply.is_closed() {
                        Ok(())
                    } else {
                        self.propagated(&record).await
                    };
                    records.push(record);
                    result
                }
            };
            let _ = challenge.reply.send(result);
        }
        let mut result = Ok(());
        for record in &records {
            if let Err(error) = self.remove(record).await {
                result = Err(error);
            }
        }
        result
    }
}
