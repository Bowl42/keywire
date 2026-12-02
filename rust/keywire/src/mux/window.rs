//! Flow-control accounting for a stream or a connection.

/// Invalid window configuration or an invalid credit operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WindowError {
    /// The initial, desired, and maximum windows are inconsistent.
    #[error("mux: invalid window configuration")]
    InvalidConfiguration,
    /// Data exceeds the currently available credit.
    #[error("mux: data beyond window")]
    InsufficientCredit,
    /// A window increment exceeds the allowed maximum or is zero.
    #[error("mux: invalid window increment")]
    InvalidIncrement,
    /// More bytes were consumed than received.
    #[error("mux: consumed more data than received")]
    InvalidConsumption,
}

/// Credit a peer has granted for data sent on a stream or connection.
#[derive(Debug, Clone)]
pub struct SendWindow {
    available: u64,
    maximum: u64,
}

impl SendWindow {
    /// Create a send window with the protocol's initial and maximum credit.
    pub fn new(initial: u64, maximum: u64) -> Result<Self, WindowError> {
        if initial == 0 || initial > maximum {
            return Err(WindowError::InvalidConfiguration);
        }
        Ok(Self {
            available: initial,
            maximum,
        })
    }

    /// Credit currently available to reserve.
    pub fn available(&self) -> u64 {
        self.available
    }

    /// Reserve credit for bytes to be sent.
    pub fn reserve(&mut self, amount: u64) -> Result<(), WindowError> {
        self.available = self
            .available
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientCredit)?;
        Ok(())
    }

    /// Apply a nonzero WINDOW increment, rejecting credit beyond the maximum.
    pub fn grant(&mut self, amount: u64) -> Result<(), WindowError> {
        if amount == 0 || amount > self.maximum - self.available {
            return Err(WindowError::InvalidIncrement);
        }
        self.available += amount;
        Ok(())
    }

    /// Return unused reserved credit without sending a WINDOW frame.
    pub fn release(&mut self, amount: u64) -> Result<(), WindowError> {
        if amount > self.maximum - self.available {
            return Err(WindowError::InvalidIncrement);
        }
        self.available += amount;
        Ok(())
    }
}

/// Credit granted to a peer, including bytes held until the application reads them.
#[derive(Debug, Clone)]
pub struct ReceiveWindow {
    available: u64,
    held: u64,
    consumed: u64,
    limit: u64,
    target: u64,
}

impl ReceiveWindow {
    /// Create a receive window. The target is granted gradually as bytes are consumed.
    pub fn new(initial: u64, target: u64, maximum: u64) -> Result<Self, WindowError> {
        if initial < 8 || initial > target || target > maximum {
            return Err(WindowError::InvalidConfiguration);
        }
        Ok(Self {
            available: initial,
            held: 0,
            consumed: 0,
            limit: initial,
            target,
        })
    }

    /// Credit the peer has left to send.
    pub fn available(&self) -> u64 {
        self.available
    }

    /// Account for incoming DATA, refusing bytes beyond the remaining credit.
    pub fn receive(&mut self, amount: u64) -> Result<(), WindowError> {
        let available = self
            .available
            .checked_sub(amount)
            .ok_or(WindowError::InsufficientCredit)?;
        self.available = available;
        self.held += amount;
        Ok(())
    }

    /// Return credit for bytes read or discarded. A returned increment must be sent
    /// as a WINDOW frame. Credit is batched at one eighth of the current window;
    /// the first batch also widens the window to the configured target.
    pub fn consume(&mut self, amount: u64) -> Result<Option<u64>, WindowError> {
        self.held = self
            .held
            .checked_sub(amount)
            .ok_or(WindowError::InvalidConsumption)?;
        self.consumed += amount;
        if self.consumed < self.limit / 8 {
            return Ok(None);
        }
        let grant = self.consumed + (self.target - self.limit);
        self.limit = self.target;
        self.consumed = 0;
        self.available += grant;
        Ok(Some(grant))
    }
}
