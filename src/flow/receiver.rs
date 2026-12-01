use crate::error::{ProtocolError, Result};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreditUpdate {
    pub connection_maximum: Option<u64>,
    pub stream_maximum: Option<(u64, u64)>,
}

/// Absolute maxima that grew because a budget was enlarged.  A shrinking
/// budget never appears here: announced limits are monotonic and are not
/// revoked, so there is nothing new to advertise.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CreditAdjustment {
    pub connection_maximum: Option<u64>,
    pub stream_maxima: Vec<(u64, u64)>,
}

impl CreditAdjustment {
    pub fn is_empty(&self) -> bool {
        self.connection_maximum.is_none() && self.stream_maxima.is_empty()
    }
}

/// Receiver credit tracks unique accepted bytes separately from application
/// consumption. Duplicate frames do not consume or release credit.
///
/// The two window fields are the *current* memory budgets.  The absolute
/// maxima advertised to the peer are the high-water marks, so lowering a
/// budget mid-connection never retracts credit already promised:
///
/// * data whose end falls inside the old maximum is still accepted;
/// * fresh data never raises the maximum by itself;
/// * as the application consumes bytes, the maximum is rebuilt as
///   `consumed + current budget`, which resumes advertising at the smaller
///   budget once the previously promised space has drained.
#[derive(Clone, Debug)]
pub struct ReceiveCredit {
    connection_window: u64,
    stream_window: u64,
    /// Highest per-stream maximum ever granted, used as the initial maximum
    /// for streams that are first observed after a budget was lowered.
    stream_maximum_high_water: u64,
    connection_maximum: u64,
    connection_unique: u64,
    connection_consumed: u64,
    streams: BTreeMap<u64, StreamReceiveCredit>,
}

#[derive(Clone, Debug)]
struct StreamReceiveCredit {
    /// Highest absolute stream offset promised to the peer.
    maximum: u64,
    /// Unique bytes accepted for this stream (including reset-skipped bytes).
    unique: u64,
    /// Highest frame end observed; `highest_offset - unique` is the number of
    /// bytes missing inside the accepted span (the hole occupancy).
    highest_offset: u64,
    consumed: u64,
}

impl ReceiveCredit {
    pub fn new(connection_window: u64, stream_window: u64) -> Self {
        Self {
            connection_window,
            stream_window,
            stream_maximum_high_water: stream_window,
            connection_maximum: connection_window,
            connection_unique: 0,
            connection_consumed: 0,
            streams: BTreeMap::new(),
        }
    }

    fn stream_mut(&mut self, stream_id: u64) -> &mut StreamReceiveCredit {
        let maximum = self.stream_maximum_high_water.max(self.stream_window);
        self.streams.entry(stream_id).or_insert(StreamReceiveCredit {
            maximum,
            unique: 0,
            highest_offset: 0,
            consumed: 0,
        })
    }

    pub fn budgets(&self) -> (u64, u64) {
        (self.connection_window, self.stream_window)
    }

    /// Adjusts the connection and per-stream memory budgets together.
    ///
    /// Existing absolute maxima are never reduced.  A larger budget raises
    /// the maxima immediately (and is reported back for advertisement); a
    /// smaller budget merely stops new maxima from growing until consumption
    /// drains the already promised space.  Repeating identical budgets
    /// therefore returns an empty adjustment and emits no control frames.
    pub fn set_windows(
        &mut self,
        connection_window: u64,
        stream_window: u64,
    ) -> CreditAdjustment {
        self.connection_window = connection_window;
        self.stream_window = stream_window;
        self.stream_maximum_high_water = self.stream_maximum_high_water.max(stream_window);

        let mut adjustment = CreditAdjustment::default();
        let desired_connection = self.connection_consumed.saturating_add(connection_window);
        if desired_connection > self.connection_maximum {
            self.connection_maximum = desired_connection;
            adjustment.connection_maximum = Some(desired_connection);
        }
        for (&stream_id, stream) in self.streams.iter_mut() {
            let desired = stream.consumed.saturating_add(stream_window);
            if desired > stream.maximum {
                stream.maximum = desired;
                adjustment.stream_maxima.push((stream_id, desired));
            }
        }
        adjustment
    }

    /// Alias for [`Self::set_windows`] phrased as a shrink operation.  Enlarging
    /// the budget through this alias behaves exactly like `set_windows`.
    pub fn shrink_windows(
        &mut self,
        connection_window: u64,
        stream_window: u64,
    ) -> CreditAdjustment {
        self.set_windows(connection_window, stream_window)
    }

    pub fn authorize(
        &mut self,
        stream_id: u64,
        frame_end: u64,
        unique_bytes: u64,
    ) -> Result<()> {
        let stream_maximum = self.stream_mut(stream_id).maximum;
        if frame_end > stream_maximum {
            return Err(ProtocolError::FlowControl {
                scope: "stream receive",
                attempted: frame_end,
                limit: stream_maximum,
            });
        }
        let attempted = self
            .connection_unique
            .checked_add(unique_bytes)
            .ok_or(ProtocolError::FlowControl {
                scope: "connection receive",
                attempted: u64::MAX,
                limit: self.connection_maximum,
            })?;
        if attempted > self.connection_maximum {
            return Err(ProtocolError::FlowControl {
                scope: "connection receive",
                attempted,
                limit: self.connection_maximum,
            });
        }
        let stream_unique = self
            .streams
            .get(&stream_id)
            .map(|stream| stream.unique)
            .unwrap_or(0);
        let stream_unique = stream_unique.checked_add(unique_bytes).ok_or(
            ProtocolError::FlowControl {
                scope: "stream receive",
                attempted: u64::MAX,
                limit: self.streams[&stream_id].maximum,
            },
        )?;
        // Validation is complete; write the connection total before borrowing
        // the stream record so the two counters move as one operation.
        self.connection_unique = attempted;
        let stream = self.stream_mut(stream_id);
        stream.unique = stream_unique;
        stream.highest_offset = stream.highest_offset.max(frame_end);
        debug_assert!(self.reconciles());
        Ok(())
    }

    pub fn on_consumed(&mut self, stream_id: u64, bytes: u64) -> Result<CreditUpdate> {
        let new_connection_consumed = self
            .connection_consumed
            .checked_add(bytes)
            .ok_or_else(|| ProtocolError::InvalidTransition {
                object: "receive credit",
                detail: "connection consumption overflow".into(),
            })?;
        if new_connection_consumed > self.connection_unique {
            return Err(ProtocolError::InvalidTransition {
                object: "receive credit",
                detail: format!(
                    "consumed {new_connection_consumed} but accepted only {}",
                    self.connection_unique
                ),
            });
        }
        let (old_stream_consumed, stream_highest, old_stream_maximum, stream_unique) = self
            .streams
            .get(&stream_id)
            .map(|stream| {
                (
                    stream.consumed,
                    stream.highest_offset,
                    stream.maximum,
                    stream.unique,
                )
            })
            .unwrap_or((0, 0, self.stream_window, 0));
        let new_stream_consumed = old_stream_consumed.checked_add(bytes).ok_or_else(|| {
            ProtocolError::InvalidTransition {
                object: "receive credit",
                detail: "stream consumption overflow".into(),
            }
        })?;
        if new_stream_consumed > stream_highest {
            return Err(ProtocolError::InvalidTransition {
                object: "receive credit",
                detail: format!(
                    "stream {stream_id} consumed {new_stream_consumed} past accepted \
                     {stream_highest}"
                ),
            });
        }
        if new_stream_consumed > stream_unique {
            return Err(ProtocolError::InvalidTransition {
                object: "receive credit",
                detail: format!(
                    "stream {stream_id} consumed {new_stream_consumed} past unique {stream_unique}"
                ),
            });
        }

        // Both levels have passed validation; commit them as one operation.
        self.connection_consumed = new_connection_consumed;
        let desired_connection = new_connection_consumed + self.connection_window;
        let connection_maximum = if desired_connection > self.connection_maximum {
            self.connection_maximum = desired_connection;
            Some(desired_connection)
        } else {
            None
        };
        let stream_window = self.stream_window;
        let stream_maximum = {
            let stream = self.stream_mut(stream_id);
            stream.consumed = new_stream_consumed;
            let desired_stream = new_stream_consumed + stream_window;
            if desired_stream > old_stream_maximum {
                stream.maximum = desired_stream;
                Some((stream_id, desired_stream))
            } else {
                None
            }
        };
        debug_assert!(self.reconciles());
        Ok(CreditUpdate {
            connection_maximum,
            stream_maximum,
        })
    }

    pub fn maximums(&self, stream_id: u64) -> (u64, u64) {
        (
            self.connection_maximum,
            self.streams
                .get(&stream_id)
                .map(|stream| stream.maximum)
                .unwrap_or_else(|| {
                    self.stream_maximum_high_water.max(self.stream_window)
                }),
        )
    }

    pub fn unique_bytes(&self) -> u64 {
        self.connection_unique
    }

    pub fn consumed_bytes(&self) -> u64 {
        self.connection_consumed
    }

    /// Bytes accepted but not yet consumed; this is the receive memory the
    /// connection budget bounds.
    pub fn outstanding_bytes(&self) -> u64 {
        self.connection_unique.saturating_sub(self.connection_consumed)
    }

    pub fn stream_unique_bytes(&self, stream_id: u64) -> u64 {
        self.streams
            .get(&stream_id)
            .map(|stream| stream.unique)
            .unwrap_or(0)
    }

    pub fn stream_consumed_bytes(&self, stream_id: u64) -> u64 {
        self.streams
            .get(&stream_id)
            .map(|stream| stream.consumed)
            .unwrap_or(0)
    }

    pub fn stream_highest_offset(&self, stream_id: u64) -> u64 {
        self.streams
            .get(&stream_id)
            .map(|stream| stream.highest_offset)
            .unwrap_or(0)
    }

    /// Bytes missing inside the accepted span of a stream.
    pub fn stream_hole_bytes(&self, stream_id: u64) -> u64 {
        self.streams
            .get(&stream_id)
            .map(|stream| stream.highest_offset.saturating_sub(stream.unique))
            .unwrap_or(0)
    }

    pub fn hole_bytes(&self) -> u64 {
        self.streams
            .values()
            .map(|stream| stream.highest_offset.saturating_sub(stream.unique))
            .sum()
    }

    /// Cross-checks the accounting identities the two budgets rely on:
    /// connection counters equal the per-stream totals, accepted bytes never
    /// exceed the announced maxima, and unique plus hole occupancy covers
    /// exactly the observed span.
    pub fn reconciles(&self) -> bool {
        let stream_unique: u64 = self.streams.values().map(|stream| stream.unique).sum();
        let stream_consumed: u64 = self.streams.values().map(|stream| stream.consumed).sum();
        self.connection_unique == stream_unique
            && self.connection_consumed == stream_consumed
            && self.connection_consumed <= self.connection_unique
            && self.connection_unique <= self.connection_maximum
            && self.streams.values().all(|stream| {
                stream.consumed <= stream.unique
                    && stream.unique <= stream.highest_offset
                    && stream.highest_offset <= stream.maximum
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicates_do_not_consume_connection_credit() {
        let mut credit = ReceiveCredit::new(10, 10);
        credit.authorize(1, 8, 8).unwrap();
        credit.authorize(1, 8, 0).unwrap();
        assert_eq!(credit.unique_bytes(), 8);
    }

    #[test]
    fn consumption_advances_absolute_limits() {
        let mut credit = ReceiveCredit::new(10, 5);
        credit.authorize(1, 5, 5).unwrap();
        let update = credit.on_consumed(1, 5).unwrap();
        assert_eq!(update.connection_maximum, Some(15));
        assert_eq!(update.stream_maximum, Some((1, 10)));
    }

    #[test]
    fn shrink_keeps_announced_maxima_and_accepts_in_flight_data() {
        let mut credit = ReceiveCredit::new(10, 10);
        credit.authorize(1, 6, 6).unwrap();
        assert_eq!(credit.maximums(1), (10, 10));

        let adjustment = credit.set_windows(4, 4);
        assert!(adjustment.is_empty(), "shrink must not advertise a new limit");
        assert_eq!(credit.maximums(1), (10, 10));

        // Data still inside the old promise is accepted.
        credit.authorize(1, 10, 4).unwrap();
        assert_eq!(credit.maximums(1), (10, 10), "fresh data must not widen");
        assert_eq!(credit.unique_bytes(), 10);

        // Anything past the old promise is rejected at both levels.
        assert!(matches!(
            credit.authorize(1, 11, 1),
            Err(ProtocolError::FlowControl {
                scope: "stream receive",
                ..
            })
        ));
        let mut connection_only = ReceiveCredit::new(10, 10);
        connection_only.authorize(2, 6, 6).unwrap();
        connection_only.set_windows(4, 10);
        assert!(matches!(
            connection_only.authorize(2, 10, 5),
            Err(ProtocolError::FlowControl {
                scope: "connection receive",
                ..
            })
        ));
    }

    #[test]
    fn repeated_budget_does_not_adjust_or_advertise() {
        let mut credit = ReceiveCredit::new(10, 10);
        credit.authorize(1, 8, 8).unwrap();
        assert!(credit.set_windows(5, 5).is_empty());
        assert!(credit.set_windows(5, 5).is_empty());
        assert_eq!(credit.budgets(), (5, 5));
        assert_eq!(credit.maximums(1), (10, 10));
    }

    #[test]
    fn consumption_resumes_advertisement_at_the_new_budget() {
        let mut credit = ReceiveCredit::new(10, 10);
        credit.authorize(1, 8, 8).unwrap();
        credit.set_windows(5, 5);

        // While the old promise drains, consuming does not shrink the limit.
        let update = credit.on_consumed(1, 4).unwrap();
        assert_eq!(update.connection_maximum, None);
        assert_eq!(update.stream_maximum, None);
        assert_eq!(credit.maximums(1), (10, 10));

        // Once consumed + new budget passes the old limit, the window advances
        // in lockstep with the smaller budget.
        let update = credit.on_consumed(1, 2).unwrap();
        assert_eq!(update.connection_maximum, Some(11));
        assert_eq!(update.stream_maximum, Some((1, 11)));
        assert_eq!(
            credit.maximums(1),
            (11, 11),
            "advertised space equals exactly the new budget"
        );
    }

    #[test]
    fn hole_occupancy_and_unique_bytes_reconcile_after_shrink() {
        let mut credit = ReceiveCredit::new(10, 10);
        credit.authorize(1, 4, 4).unwrap();
        credit.authorize(1, 10, 4).unwrap();
        assert_eq!(credit.stream_unique_bytes(1), 8);
        assert_eq!(credit.stream_hole_bytes(1), 2);
        credit.set_windows(4, 4);
        assert!(credit.reconciles());

        // Filling the hole turns the two missing bytes into unique bytes.
        credit.authorize(1, 6, 2).unwrap();
        assert_eq!(credit.stream_unique_bytes(1), 10);
        assert_eq!(credit.stream_hole_bytes(1), 0);
        assert_eq!(credit.stream_highest_offset(1), 10);
        assert!(credit.reconciles());

        // Consuming those bytes releases space.  Once `consumed + budget`
        // exceeds the old promise, the advertisement resumes at the smaller
        // budget without ever lowering the old maximum.
        let update = credit.on_consumed(1, 6).unwrap();
        assert_eq!(update.connection_maximum, None);
        assert_eq!(update.stream_maximum, None);
        let update = credit.on_consumed(1, 1).unwrap();
        assert_eq!(update.connection_maximum, Some(11));
        assert_eq!(update.stream_maximum, Some((1, 11)));
        assert_eq!(credit.outstanding_bytes(), 3);
        assert!(credit.reconciles());
    }

    #[test]
    fn combined_adjustment_keeps_both_levels_balanced() {
        let mut credit = ReceiveCredit::new(12, 8);
        credit.authorize(1, 8, 8).unwrap();
        credit.authorize(2, 4, 4).unwrap();
        assert!(credit.reconciles());

        let adjustment = credit.set_windows(6, 3);
        assert!(adjustment.is_empty());
        assert_eq!(credit.maximums(1), (12, 8));
        assert_eq!(credit.maximums(2), (12, 8));
        assert!(credit.reconciles());

        credit.on_consumed(1, 5).unwrap();
        credit.on_consumed(2, 1).unwrap();
        assert!(credit.reconciles());
        assert_eq!(
            credit.connection_unique,
            credit.stream_unique_bytes(1) + credit.stream_unique_bytes(2)
        );
        assert_eq!(
            credit.connection_consumed,
            credit.stream_consumed_bytes(1) + credit.stream_consumed_bytes(2)
        );

        // A stream first observed after the shrink starts at the old
        // high-water maximum, so data already in flight is still accepted once
        // the fully committed connection budget has drained.
        assert!(matches!(
            credit.authorize(3, 8, 1),
            Err(ProtocolError::FlowControl {
                scope: "connection receive",
                ..
            })
        ));
        credit.on_consumed(1, 1).unwrap();
        credit.on_consumed(2, 2).unwrap();
        credit.authorize(3, 8, 1).unwrap();
        assert_eq!(credit.maximums(3), (15, 8));
        assert!(credit.reconciles());
    }
}
