//! Stable diagnostics produced while analyzing a PROM image.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::address::VirtualAddress;

/// Diagnostic severity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational context that does not affect correctness.
    Info,
    /// A conservative analysis limitation or suspicious input property.
    Warning,
    /// A condition that prevents a requested guarantee.
    Error,
}

/// One machine-readable analysis diagnostic.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Stable diagnostic code.
    pub code: String,
    /// Severity of the condition.
    pub severity: Severity,
    /// Human-readable explanation.
    pub message: String,
    /// Related instruction or data address, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<VirtualAddress>,
    /// Deterministically ordered supporting values.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

impl Diagnostic {
    /// Creates a diagnostic without supporting details.
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        severity: Severity,
        message: impl Into<String>,
        address: Option<VirtualAddress>,
    ) -> Self {
        Self {
            code: code.into(),
            severity,
            message: message.into(),
            address,
            details: BTreeMap::new(),
        }
    }

    /// Adds a supporting key-value pair.
    #[must_use]
    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
}
