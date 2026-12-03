//! Role and key ordering for peer-to-peer path offers.

use super::{Error, Network, Role, now_ms};
use crate::identity::Key;

impl Network {
    /// Decide which device offers a peer-to-peer path to the other device.
    ///
    /// A non-owner offers to an owner. When both devices have the same owner
    /// status, the device with the smaller Noise key offers. A key not
    /// currently admitted by the local roster is treated as a non-owner.
    pub fn offers_rtc(&self, remote: Key) -> Result<bool, Error> {
        let roster = self.0.cfg.roster.snapshot()?;
        let now = now_ms();
        let local = self.0.cfg.handshake.keypair.public;
        let local_owner = roster
            .admit(&local, now)
            .is_some_and(|(role, _)| role == Role::Owner);
        let remote_owner = roster
            .admit(&remote, now)
            .is_some_and(|(role, _)| role == Role::Owner);
        Ok(if local_owner != remote_owner {
            remote_owner
        } else {
            local < remote
        })
    }
}
