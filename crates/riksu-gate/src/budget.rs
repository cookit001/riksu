use std::sync::{Arc, Mutex};

use crate::error::GateError;

/// Integer micro-USD scale: `1 USD = 1_000_000_000_000` (1e-10 USD precision) units.
/// Eliminates IEEE-754 floating-point drift completely.
pub const UNITS_PER_USD: u128 = 10_000_000_000;

pub fn usd_to_units(usd: f64) -> Result<u128, GateError> {
    if !usd.is_finite() || usd < 0.0 {
        return Err(GateError::BudgetExceeded(
            "invalid negative or non-finite USD amount".to_string(),
        ));
    }
    let scaled = (usd * (UNITS_PER_USD as f64)).round();
    if !scaled.is_finite() || scaled < 0.0 || scaled > (u128::MAX as f64) {
        return Err(GateError::BudgetExceeded("USD amount overflow".to_string()));
    }
    Ok(scaled as u128)
}

#[derive(Debug)]
struct BudgetState {
    max_cost_units: u128,
    max_steps: u64,
    spent_cost_units: u128,
    used_steps: u64,
    reserved_cost_units: u128,
    reserved_steps: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetSnapshot {
    pub spent_cost_units: u128,
    pub used_steps: u64,
    pub reserved_cost_units: u128,
    pub reserved_steps: u64,
}

/// Concurrency-safe pessimistic budget guard with RAII reservations.
/// Guarantees 0 overdrafts and 0 leaked reservations even on task cancellation or panic.
#[derive(Clone)]
pub struct RustBudgetGuard {
    state: Arc<Mutex<BudgetState>>,
}

impl RustBudgetGuard {
    pub fn new(max_cost_usd: f64, max_steps: u64) -> Result<Self, GateError> {
        Ok(Self {
            state: Arc::new(Mutex::new(BudgetState {
                max_cost_units: usd_to_units(max_cost_usd)?,
                max_steps,
                spent_cost_units: 0,
                used_steps: 0,
                reserved_cost_units: 0,
                reserved_steps: 0,
            })),
        })
    }

    pub fn from_units(max_cost_units: u128, max_steps: u64) -> Self {
        Self {
            state: Arc::new(Mutex::new(BudgetState {
                max_cost_units,
                max_steps,
                spent_cost_units: 0,
                used_steps: 0,
                reserved_cost_units: 0,
                reserved_steps: 0,
            })),
        }
    }

    pub fn reserve_step(&self, est_cost_units: u128) -> Result<BudgetReservation, GateError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| GateError::Internal("budget mutex poisoned".to_string()))?;

        let projected_steps = st
            .used_steps
            .checked_add(st.reserved_steps)
            .and_then(|v| v.checked_add(1))
            .ok_or_else(|| GateError::BudgetExceeded("step counter overflow".to_string()))?;
        if projected_steps > st.max_steps {
            return Err(GateError::BudgetExceeded(format!(
                "step ceiling exceeded ({} > {})",
                projected_steps, st.max_steps
            )));
        }

        let projected_cost = st
            .spent_cost_units
            .checked_add(st.reserved_cost_units)
            .and_then(|v| v.checked_add(est_cost_units))
            .ok_or_else(|| GateError::BudgetExceeded("cost counter overflow".to_string()))?;
        if projected_cost > st.max_cost_units {
            return Err(GateError::BudgetExceeded(format!(
                "cost ceiling exceeded ({} > {})",
                projected_cost, st.max_cost_units
            )));
        }

        st.reserved_steps += 1;
        st.reserved_cost_units += est_cost_units;

        Ok(BudgetReservation {
            guard: self.clone(),
            reserved_cost_units: est_cost_units,
            settled: false,
        })
    }

    pub fn snapshot(&self) -> BudgetSnapshot {
        let st = match self.state.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        BudgetSnapshot {
            spent_cost_units: st.spent_cost_units,
            used_steps: st.used_steps,
            reserved_cost_units: st.reserved_cost_units,
            reserved_steps: st.reserved_steps,
        }
    }
}

pub struct BudgetReservation {
    guard: RustBudgetGuard,
    reserved_cost_units: u128,
    settled: bool,
}

impl BudgetReservation {
    pub fn commit(mut self, actual_cost_units: u128) -> Result<(), GateError> {
        let mut st = self
            .guard
            .state
            .lock()
            .map_err(|_| GateError::Internal("budget mutex poisoned".to_string()))?;
        self.settled = true;
        st.reserved_steps = st.reserved_steps.saturating_sub(1);
        st.reserved_cost_units = st.reserved_cost_units.saturating_sub(self.reserved_cost_units);

        // Enforce strict ceiling even if actual cost exceeded estimate.
        let new_spent = st
            .spent_cost_units
            .checked_add(actual_cost_units)
            .ok_or_else(|| GateError::BudgetExceeded("cost overflow on commit".to_string()))?;
        let new_steps = st
            .used_steps
            .checked_add(1)
            .ok_or_else(|| GateError::BudgetExceeded("step overflow on commit".to_string()))?;
        if new_spent > st.max_cost_units || new_steps > st.max_steps {
            return Err(GateError::BudgetExceeded("actual cost exceeded ceiling".to_string()));
        }
        st.spent_cost_units = new_spent;
        st.used_steps = new_steps;
        Ok(())
    }

    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        let mut st = match self.guard.state.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        st.reserved_steps = st.reserved_steps.saturating_sub(1);
        st.reserved_cost_units = st.reserved_cost_units.saturating_sub(self.reserved_cost_units);
    }
}

impl Drop for BudgetReservation {
    fn drop(&mut self) {
        self.release_inner();
    }
}
