use sha2::{Digest, Sha256};

const GENESIS_DIGEST: &str = "GENESIS";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub sequence: u64,
    pub recorded_at: u64,
    pub actor: String,
    pub action: String,
    pub subject_id: String,
    pub details: String,
    pub previous_digest: String,
    pub digest: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuditRegistry {
    entries: Vec<AuditEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    EmptyField,
    TimestampRegression,
    SequenceOverflow,
    SequenceMismatch { expected: u64, actual: u64 },
    PreviousDigestMismatch { sequence: u64 },
    DigestMismatch { sequence: u64 },
}

impl AuditRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn from_entries(entries: Vec<AuditEntry>) -> Result<Self, AuditError> {
        let registry = Self { entries };
        registry.verify()?;
        Ok(registry)
    }

    pub fn append(
        &mut self,
        recorded_at: u64,
        actor: impl Into<String>,
        action: impl Into<String>,
        subject_id: impl Into<String>,
        details: impl Into<String>,
    ) -> Result<&AuditEntry, AuditError> {
        let actor = actor.into();
        let action = action.into();
        let subject_id = subject_id.into();
        let details = details.into();
        if actor.trim().is_empty() || action.trim().is_empty() || subject_id.trim().is_empty() {
            return Err(AuditError::EmptyField);
        }
        if self
            .entries
            .last()
            .is_some_and(|last| recorded_at < last.recorded_at)
        {
            return Err(AuditError::TimestampRegression);
        }

        let sequence = self
            .entries
            .last()
            .map_or(Some(1), |last| last.sequence.checked_add(1))
            .ok_or(AuditError::SequenceOverflow)?;
        let previous_digest = self
            .entries
            .last()
            .map_or(GENESIS_DIGEST, |last| last.digest.as_str())
            .to_owned();
        let digest = calculate_digest(
            sequence,
            recorded_at,
            &actor,
            &action,
            &subject_id,
            &details,
            &previous_digest,
        );
        self.entries.push(AuditEntry {
            sequence,
            recorded_at,
            actor,
            action,
            subject_id,
            details,
            previous_digest,
            digest,
        });
        Ok(self.entries.last().expect("entry was appended"))
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        let mut previous_digest = GENESIS_DIGEST;
        let mut previous_recorded_at = None;
        for (index, entry) in self.entries.iter().enumerate() {
            let expected_sequence = u64::try_from(index)
                .ok()
                .and_then(|value| value.checked_add(1))
                .ok_or(AuditError::SequenceOverflow)?;
            if entry.sequence != expected_sequence {
                return Err(AuditError::SequenceMismatch {
                    expected: expected_sequence,
                    actual: entry.sequence,
                });
            }
            if entry.previous_digest != previous_digest {
                return Err(AuditError::PreviousDigestMismatch {
                    sequence: entry.sequence,
                });
            }
            if previous_recorded_at.is_some_and(|recorded_at| entry.recorded_at < recorded_at) {
                return Err(AuditError::TimestampRegression);
            }
            if entry.actor.trim().is_empty()
                || entry.action.trim().is_empty()
                || entry.subject_id.trim().is_empty()
            {
                return Err(AuditError::EmptyField);
            }
            let expected_digest = calculate_digest(
                entry.sequence,
                entry.recorded_at,
                &entry.actor,
                &entry.action,
                &entry.subject_id,
                &entry.details,
                &entry.previous_digest,
            );
            if entry.digest != expected_digest {
                return Err(AuditError::DigestMismatch {
                    sequence: entry.sequence,
                });
            }
            previous_digest = &entry.digest;
            previous_recorded_at = Some(entry.recorded_at);
        }
        Ok(())
    }
}

fn update_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn calculate_digest(
    sequence: u64,
    recorded_at: u64,
    actor: &str,
    action: &str,
    subject_id: &str,
    details: &str,
    previous_digest: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"eco-retail-audit-registry-v1");
    hasher.update(sequence.to_be_bytes());
    hasher.update(recorded_at.to_be_bytes());
    update_field(&mut hasher, actor.as_bytes());
    update_field(&mut hasher, action.as_bytes());
    update_field(&mut hasher, subject_id.as_bytes());
    update_field(&mut hasher, details.as_bytes());
    update_field(&mut hasher, previous_digest.as_bytes());
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::{AuditError, AuditRegistry};

    #[test]
    fn appends_a_stable_linked_chain_and_accepts_equal_timestamps() {
        let mut registry = AuditRegistry::new();
        registry
            .append(100, "associate-1", "stock-counted", "sku-9", "count=12")
            .expect("valid event");
        registry
            .append(100, "associate-2", "order-packed", "order-2", "box=small")
            .expect("equal timestamps preserve append order");
        registry.verify().expect("valid chain");

        let entries = registry.entries();
        assert_eq!(entries[0].sequence, 1);
        assert_eq!(entries[0].previous_digest, "GENESIS");
        assert_eq!(entries[1].sequence, 2);
        assert_eq!(entries[1].previous_digest, entries[0].digest);
        assert_eq!(entries[0].digest.len(), 64);
    }

    #[test]
    fn rejects_empty_identity_fields_and_timestamp_regression_without_appending() {
        let mut registry = AuditRegistry::new();
        assert_eq!(
            registry.append(1, " ", "sale", "sku", ""),
            Err(AuditError::EmptyField)
        );
        registry
            .append(10, "cashier", "sale", "sku", "qty=1")
            .expect("valid event");
        assert_eq!(
            registry.append(9, "cashier", "return", "sku", "qty=1"),
            Err(AuditError::TimestampRegression)
        );
        assert_eq!(registry.entries().len(), 1);
        registry
            .verify()
            .expect("rejected events do not corrupt chain");
    }

    #[test]
    fn detects_payload_and_link_tampering() {
        let mut registry = AuditRegistry::new();
        registry
            .append(10, "cashier", "sale", "sku", "qty=1")
            .expect("valid event");
        registry
            .append(11, "cashier", "return", "sku", "qty=1")
            .expect("valid event");

        let mut modified = registry.entries().to_vec();
        modified[0].details = "qty=99".into();
        assert_eq!(
            AuditRegistry::from_entries(modified),
            Err(AuditError::DigestMismatch { sequence: 1 })
        );

        let mut modified = registry.entries().to_vec();
        modified[1].previous_digest = "forged-link".into();
        assert_eq!(
            AuditRegistry::from_entries(modified),
            Err(AuditError::PreviousDigestMismatch { sequence: 2 })
        );
    }

    #[test]
    fn validates_imported_sequence_and_timestamp_order() {
        let mut registry = AuditRegistry::new();
        registry
            .append(10, "cashier", "sale", "sku", "qty=1")
            .expect("valid event");
        registry
            .append(11, "cashier", "return", "sku", "qty=1")
            .expect("valid event");

        let mut modified = registry.entries().to_vec();
        modified[1].sequence = 7;
        assert_eq!(
            AuditRegistry::from_entries(modified),
            Err(AuditError::SequenceMismatch {
                expected: 2,
                actual: 7
            })
        );

        let mut modified = registry.entries().to_vec();
        modified[1].recorded_at = 9;
        assert_eq!(
            AuditRegistry::from_entries(modified),
            Err(AuditError::TimestampRegression)
        );
    }

    #[test]
    fn digest_encodes_field_boundaries() {
        let mut first = AuditRegistry::new();
        let mut second = AuditRegistry::new();
        first
            .append(1, "ab", "c", "subject", "")
            .expect("valid event");
        second
            .append(1, "a", "bc", "subject", "")
            .expect("valid event");
        assert_ne!(first.entries()[0].digest, second.entries()[0].digest);
    }
}
