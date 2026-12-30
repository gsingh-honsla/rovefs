use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    pub bytes: u64,
    pub last_used: u64,
    pub pinned: bool,
    pub in_use: bool,
    pub pending: bool,
    pub verified: bool,
    pub backed_up: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub candidates: Vec<String>,
    pub reclaim_bytes: u64,
    pub shortfall_bytes: u64,
}

pub fn plan(
    entries: &[Entry],
    capacity: u64,
    free: u64,
    cache_limit: u64,
    reserve_percent: u8,
) -> Result<Plan, String> {
    if capacity == 0 {
        return Err("capacity must be greater than zero".to_string());
    }
    if free > capacity {
        return Err("free space cannot exceed capacity".to_string());
    }
    if reserve_percent > 100 {
        return Err("reserve_percent must be between 0 and 100".to_string());
    }

    let mut seen_paths = HashSet::with_capacity(entries.len());
    let mut total_bytes: u64 = 0;
    let mut temp_cache_bytes: u64 = 0;
    let mut eligible: Vec<&Entry> = Vec::new();

    for entry in entries {
        validate_relative_path(&entry.path)?;
        if !seen_paths.insert(entry.path.as_str()) {
            return Err(format!("duplicate entry path: {}", entry.path));
        }

        total_bytes = total_bytes
            .checked_add(entry.bytes)
            .ok_or_else(|| "total entry bytes overflow u64".to_string())?;

        if !entry.pinned {
            temp_cache_bytes = temp_cache_bytes
                .checked_add(entry.bytes)
                .ok_or_else(|| "temporary cache bytes overflow u64".to_string())?;
        }

        if is_evictable(entry) && entry.bytes > 0 {
            eligible.push(entry);
        }
    }

    let _ = total_bytes;

    let reserve_bytes = ceil_percent(capacity, reserve_percent)?;
    let free_deficit = reserve_bytes.saturating_sub(free);
    let cache_excess = temp_cache_bytes.saturating_sub(cache_limit);
    let required_reclaim = free_deficit.max(cache_excess);

    if required_reclaim == 0 {
        return Ok(Plan {
            candidates: Vec::new(),
            reclaim_bytes: 0,
            shortfall_bytes: 0,
        });
    }

    eligible.sort_unstable_by(|a, b| {
        a.last_used
            .cmp(&b.last_used)
            .then_with(|| b.bytes.cmp(&a.bytes))
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut candidates = Vec::new();
    let mut reclaim_bytes: u64 = 0;

    for entry in eligible {
        if reclaim_bytes >= required_reclaim {
            break;
        }
        reclaim_bytes = reclaim_bytes
            .checked_add(entry.bytes)
            .ok_or_else(|| "reclaim bytes overflow u64".to_string())?;
        candidates.push(entry.path.clone());
    }

    let shortfall_bytes = required_reclaim.saturating_sub(reclaim_bytes);

    Ok(Plan {
        candidates,
        reclaim_bytes,
        shortfall_bytes,
    })
}

fn is_evictable(entry: &Entry) -> bool {
    !entry.pinned && !entry.in_use && !entry.pending && entry.verified && entry.backed_up
}

fn ceil_percent(capacity: u64, percent: u8) -> Result<u64, String> {
    let numerator = u128::from(capacity) * u128::from(percent);
    let reserve = numerator.div_ceil(100);
    u64::try_from(reserve).map_err(|_| "reserve byte target overflows u64".to_string())
}

fn validate_relative_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.trim().is_empty() {
        return Err("entry path must not be empty".to_string());
    }
    if path.contains('\\') {
        return Err(format!("entry path must not contain backslashes: {path}"));
    }
    if path.chars().any(char::is_control) {
        return Err("entry path must not contain control characters".to_string());
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!("entry path must not have a drive prefix: {path}"));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!("invalid or escaping entry path: {path}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evictable(path: &str, bytes: u64, last_used: u64) -> Entry {
        Entry {
            path: path.to_string(),
            bytes,
            last_used,
            pinned: false,
            in_use: false,
            pending: false,
            verified: true,
            backed_up: true,
        }
    }

    #[test]
    fn no_reclaim_needed_returns_empty_plan() {
        let entries = vec![
            evictable("a/one.bin", 100, 1),
            evictable("a/two.bin", 150, 2),
        ];
        let result = plan(&entries, 1_000, 300, 300, 20).expect("plan should succeed");
        assert_eq!(
            result,
            Plan {
                candidates: vec![],
                reclaim_bytes: 0,
                shortfall_bytes: 0,
            }
        );
    }

    #[test]
    fn combines_reserve_and_cache_targets_without_double_counting() {
        // Reserve: ceil(1000 * 25 / 100) = 250 -> free deficit = 150.
        // Temp cache = 420, cache_limit = 300 -> cache excess = 120.
        // Combined requirement = max(150, 120) = 150 (not 270).
        let entries = vec![
            evictable("c.bin", 200, 30),
            evictable("a.bin", 100, 10),
            evictable("b.bin", 120, 20),
        ];
        let result = plan(&entries, 1_000, 100, 300, 25).expect("plan should succeed");
        assert_eq!(result.candidates, vec!["a.bin", "b.bin"]);
        assert_eq!(result.reclaim_bytes, 220);
        assert_eq!(result.shortfall_bytes, 0);
    }

    #[test]
    fn reserve_percent_uses_ceiling_division() {
        // ceil(101 * 10 / 100) = 11 -> free = 10 leaves deficit of 1 byte.
        let entries = vec![evictable("tiny.bin", 4, 1)];
        let result = plan(&entries, 101, 10, 1_000, 10).expect("plan should succeed");
        assert_eq!(result.candidates, vec!["tiny.bin"]);
        assert_eq!(result.reclaim_bytes, 4);
        assert_eq!(result.shortfall_bytes, 0);
    }

    #[test]
    fn pinned_entries_are_excluded_from_cache_target_and_eviction() {
        let mut pinned = evictable("pinned.bin", 900, 1);
        pinned.pinned = true;
        let entries = vec![pinned, evictable("temp.bin", 80, 2)];

        // Temp cache is 80 <= cache_limit 100, and free 500 >= reserve 100.
        let result = plan(&entries, 1_000, 500, 100, 10).expect("plan should succeed");
        assert_eq!(result.candidates, Vec::<String>::new());
        assert_eq!(result.reclaim_bytes, 0);
        assert_eq!(result.shortfall_bytes, 0);
    }

    #[test]
    fn never_evicts_protected_entries_and_reports_shortfall() {
        let mut pinned = evictable("pinned.bin", 100, 1);
        pinned.pinned = true;

        let mut in_use = evictable("open.bin", 100, 2);
        in_use.in_use = true;

        let mut pending = evictable("pending.bin", 100, 3);
        pending.pending = true;

        let mut unverified = evictable("unverified.bin", 100, 4);
        unverified.verified = false;

        let mut not_backed_up = evictable("local_only.bin", 100, 5);
        not_backed_up.backed_up = false;

        let eligible = evictable("safe.bin", 60, 6);

        let entries = vec![pinned, in_use, pending, unverified, not_backed_up, eligible];

        // Non-pinned temp cache = 460, cache_limit = 200 -> excess = 260.
        // Only safe.bin (60) is evictable -> shortfall = 200.
        let result = plan(&entries, 1_000, 900, 200, 10).expect("plan should succeed");
        assert_eq!(result.candidates, vec!["safe.bin"]);
        assert_eq!(result.reclaim_bytes, 60);
        assert_eq!(result.shortfall_bytes, 200);
    }

    #[test]
    fn orders_by_lru_then_larger_then_path_deterministically() {
        let entries = vec![
            evictable("z.bin", 100, 20),
            evictable("b.bin", 100, 10),
            evictable("c.bin", 200, 10),
            evictable("a.bin", 200, 10),
            evictable("zero.bin", 0, 1),
        ];

        // Require all 600 bytes to inspect full deterministic ordering; zero.bin skipped.
        let result = plan(&entries, 1_000, 0, 0, 0).expect("plan should succeed");
        assert_eq!(result.candidates, vec!["a.bin", "c.bin", "b.bin", "z.bin"]);
        assert_eq!(result.reclaim_bytes, 600);
        assert_eq!(result.shortfall_bytes, 0);

        let reversed: Vec<Entry> = entries.into_iter().rev().collect();
        let reversed_result = plan(&reversed, 1_000, 0, 0, 0).expect("plan should succeed");
        assert_eq!(reversed_result, result);
    }

    #[test]
    fn cache_excess_dominates_smaller_free_deficit_without_double_counting() {
        // Reserve: ceil(1000 * 25 / 100) = 250 -> free = 240 gives free deficit = 10.
        // Temp cache = 220, cache_limit = 100 -> cache excess = 120.
        // Combined requirement = max(10, 120) = 120.
        let mut pinned = evictable("pinned.bin", 500, 1);
        pinned.pinned = true;
        let entries = vec![
            pinned,
            evictable("old.bin", 80, 2),
            evictable("mid.bin", 90, 3),
            evictable("new.bin", 50, 4),
        ];

        let result = plan(&entries, 1_000, 240, 100, 25).expect("plan should succeed");
        assert_eq!(result.candidates, vec!["old.bin", "mid.bin"]);
        assert_eq!(result.reclaim_bytes, 170);
        assert_eq!(result.shortfall_bytes, 0);
    }

    #[test]
    fn rejects_invalid_and_escaping_paths() {
        let bad_paths = [
            "",
            "   ",
            "/",
            "/etc/passwd",
            "a/",
            "a//b",
            ".",
            "./a",
            "a/./b",
            "a/.",
            "..",
            "../secret",
            "a/../b",
            "a/..",
            "a\\b",
            "..\\secret",
            "C:foo",
            "C:/foo",
            "bad\0name",
            "bad\nname",
        ];

        for bad in bad_paths {
            let entries = vec![evictable(bad, 10, 1)];
            assert!(
                plan(&entries, 1_000, 900, 1_000, 0).is_err(),
                "expected path {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn rejects_duplicate_paths_even_when_no_reclaim_needed() {
        let mut pinned = evictable("dup/file.bin", 50, 1);
        pinned.pinned = true;
        let entries = vec![pinned, evictable("dup/file.bin", 50, 2)];
        assert!(plan(&entries, 1_000, 900, 1_000, 0).is_err());
    }

    #[test]
    fn rejects_invalid_numeric_inputs_and_overflow() {
        let empty: Vec<Entry> = Vec::new();
        assert!(plan(&empty, 0, 0, 0, 0).is_err());
        assert!(plan(&empty, 100, 101, 50, 10).is_err());
        assert!(plan(&empty, 100, 50, 50, 101).is_err());

        let overflow_entries = vec![evictable("a.bin", u64::MAX, 1), evictable("b.bin", 1, 2)];
        assert!(plan(&overflow_entries, u64::MAX, 0, 0, 10).is_err());
    }

    #[test]
    fn handles_u64_max_capacity_without_overflow() {
        let entries = vec![evictable("a.bin", 100, 1)];
        let result = plan(&entries, u64::MAX, u64::MAX - 50, u64::MAX, 100)
            .expect("plan should handle u64::MAX cleanly");
        assert_eq!(result.candidates, vec!["a.bin"]);
        assert_eq!(result.reclaim_bytes, 100);
        assert_eq!(result.shortfall_bytes, 0);
    }

    #[test]
    fn entry_deserialize_rejects_missing_or_malformed_flags_and_plan_serializes() {
        let valid_json = r#"{
            "path": "dir/item.bin",
            "bytes": 42,
            "last_used": 100,
            "pinned": false,
            "in_use": false,
            "pending": false,
            "verified": true,
            "backed_up": true
        }"#;
        let entry: Entry = serde_json::from_str(valid_json).expect("valid entry should parse");
        assert_eq!(entry, evictable("dir/item.bin", 42, 100));

        // Missing required flag (`backed_up`).
        let missing_flag = r#"{
            "path": "dir/item.bin",
            "bytes": 42,
            "last_used": 100,
            "pinned": false,
            "in_use": false,
            "pending": false,
            "verified": true
        }"#;
        assert!(serde_json::from_str::<Entry>(missing_flag).is_err());

        // Malformed flag type (`pinned` as string instead of bool).
        let malformed_flag = r#"{
            "path": "dir/item.bin",
            "bytes": 42,
            "last_used": 100,
            "pinned": "false",
            "in_use": false,
            "pending": false,
            "verified": true,
            "backed_up": true
        }"#;
        assert!(serde_json::from_str::<Entry>(malformed_flag).is_err());

        let result = plan(&[entry], 100, 0, 0, 10).expect("plan should succeed");
        let serialized = serde_json::to_value(&result).expect("plan should serialize");
        assert_eq!(
            serialized,
            serde_json::json!({
                "candidates": ["dir/item.bin"],
                "reclaim_bytes": 42,
                "shortfall_bytes": 0
            })
        );
    }
}
