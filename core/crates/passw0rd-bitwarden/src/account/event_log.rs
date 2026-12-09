//! Queuing and uploading organization events (see [`crate::events`]).

use passw0rd_proto::v1::FieldRef;

use super::{Account, Handle};
use crate::Result;
use crate::events::{self, ClientEvent, MAX_PENDING};

impl Account {
    /// Queues an event for an item, if the item belongs to an organization that keeps event
    /// logs. Needs the account unlocked (the item's owner comes from the decrypted vault).
    pub fn record_event(&mut self, kind: u16, item_id: &str) {
        let Some(org) = self
            .unlocked
            .as_ref()
            .and_then(|u| u.doc.items.iter().find(|i| i.id == item_id))
            .map(|i| i.organization_id.clone())
            .filter(|o| !o.is_empty())
        else {
            return;
        };
        let logged = self
            .record
            .sync
            .as_ref()
            .is_some_and(|s| events::organization_uses_events(s, &org));
        if !logged {
            return;
        }
        if self.events.len() >= MAX_PENDING {
            self.events.remove(0);
        }
        self.events.push(ClientEvent {
            kind,
            cipher_id: item_id.to_owned(),
            organization_id: org,
            date: events::now(),
        });
    }

    fn item_event(
        &mut self,
        item_id: &str,
        pick: impl Fn(&passw0rd_proto::v1::Item) -> Option<u16>,
    ) {
        let kind = self
            .unlocked
            .as_ref()
            .and_then(|u| u.doc.items.iter().find(|i| i.id == item_id))
            .and_then(pick);
        if let Some(kind) = kind {
            self.record_event(kind, item_id);
        }
    }

    /// A field's value was shown.
    pub fn record_reveal(&mut self, item_id: &str, field: &FieldRef) {
        self.item_event(item_id, |i| events::for_reveal(i, field));
    }

    /// A field's value was copied.
    pub fn record_copy(&mut self, item_id: &str, field: &FieldRef) {
        self.item_event(item_id, |i| events::for_copy(i, field));
    }

    #[must_use]
    pub fn pending_events(&self) -> usize {
        self.events.len()
    }
}

/// Uploads the queued events; on failure they stay queued (ahead of newer ones).
pub async fn upload_events<H: Handle>(h: &H) -> Result<()> {
    let (api, pending) = h.with(|a| Ok((a.api(), std::mem::take(&mut a.events))))?;
    if pending.is_empty() {
        return Ok(());
    }
    match events::upload(&api, pending).await {
        Ok(()) => Ok(()),
        Err((e, rest)) => {
            h.with(|a| {
                let newer = std::mem::take(&mut a.events);
                a.events = rest;
                a.events.extend(newer);
                let excess = a.events.len().saturating_sub(MAX_PENDING);
                a.events.drain(..excess);
                Ok(())
            })?;
            Err(e)
        }
    }
}
