//! Deterministic, bounded dictionary mutation rules shared with the Python engine.
use anyhow::{anyhow, Result};
use std::collections::HashSet;

pub const RULES: &[&str] = &[
    "capitalize",
    "upper",
    "lower",
    "leetspeak",
    "append-digits",
    "append-years",
];
pub const MAX_MUTATED_CANDIDATES: usize = 250_000;
const LEET: &[(char, char)] = &[
    ('a', '4'),
    ('e', '3'),
    ('i', '1'),
    ('o', '0'),
    ('s', '5'),
    ('t', '7'),
];

fn variants(word: &str, rule: &str) -> Vec<String> {
    match rule {
        "capitalize" => {
            let mut chars = word.chars();
            match chars.next() {
                None => Vec::new(),
                Some(first) => {
                    let mut value: String = first.to_uppercase().collect();
                    value.extend(chars.flat_map(char::to_lowercase));
                    if value == word {
                        Vec::new()
                    } else {
                        vec![value]
                    }
                }
            }
        }
        "upper" => {
            let value = word.to_uppercase();
            if value == word {
                Vec::new()
            } else {
                vec![value]
            }
        }
        "lower" => {
            let value = word.to_lowercase();
            if value == word {
                Vec::new()
            } else {
                vec![value]
            }
        }
        "leetspeak" => {
            let value: String = word
                .chars()
                .map(|ch| {
                    LEET.iter()
                        .find(|(from, _)| *from == ch)
                        .map(|(_, to)| *to)
                        .unwrap_or(ch)
                })
                .collect();
            if value == word {
                Vec::new()
            } else {
                vec![value]
            }
        }
        "append-digits" => (0..=99).map(|n| format!("{word}{n}")).collect(),
        "append-years" => (2000..=2030).map(|year| format!("{word}{year}")).collect(),
        _ => Vec::new(),
    }
}

/// Expand originals and selected variants in stable first-seen order.
/// The function fails closed when the configured safety budget would be exceeded.
pub fn mutate_candidates<I, S>(
    words: I,
    selected_rules: &[String],
    max_candidates: usize,
) -> Result<Vec<String>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    if !(1..=MAX_MUTATED_CANDIDATES).contains(&max_candidates) {
        return Err(anyhow!(
            "mutation candidate limit must be between 1 and {MAX_MUTATED_CANDIDATES}"
        ));
    }
    for rule in selected_rules {
        if rule != "all" && !RULES.contains(&rule.as_str()) {
            return Err(anyhow!("unknown mutation rule: {rule}"));
        }
    }
    let mut selected = Vec::new();
    if selected_rules.iter().any(|rule| rule == "all") {
        selected = RULES.iter().map(|rule| (*rule).to_string()).collect();
    } else {
        for rule in selected_rules {
            if !selected.contains(rule) {
                selected.push(rule.clone());
            }
        }
    }

    let mut output = Vec::new();
    let mut seen = HashSet::new();
    let add = |value: String, output: &mut Vec<String>, seen: &mut HashSet<String>| -> Result<()> {
        if seen.insert(value.clone()) {
            if output.len() >= max_candidates {
                return Err(anyhow!(
                    "mutation expansion exceeds the {max_candidates}-candidate safety limit; use fewer rules or a smaller wordlist"
                ));
            }
            output.push(value);
        }
        Ok(())
    };

    for word in words {
        let word = word.as_ref();
        if word.is_empty() {
            continue;
        }
        add(word.to_string(), &mut output, &mut seen)?;
        for rule in &selected {
            for candidate in variants(word, rule) {
                add(candidate, &mut output, &mut seen)?;
            }
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutations_match_python_rule_order_and_ranges() {
        let words = vec!["hash".to_string()];
        let rules = vec![
            "capitalize".to_string(),
            "leetspeak".to_string(),
            "append-digits".to_string(),
            "append-years".to_string(),
        ];
        let result = mutate_candidates(words, &rules, MAX_MUTATED_CANDIDATES).unwrap();
        assert_eq!(&result[..4], &["hash", "Hash", "h45h", "hash0"]);
        assert!(result.contains(&"hash99".to_string()));
        assert!(result.contains(&"hash2000".to_string()));
        assert!(result.contains(&"hash2030".to_string()));
        assert!(!result.contains(&"hash1990".to_string()));
    }

    #[test]
    fn all_rules_are_deduplicated_in_first_seen_order() {
        let result =
            mutate_candidates(vec!["HASH"], &["all".to_string()], MAX_MUTATED_CANDIDATES).unwrap();
        assert_eq!(result[0], "HASH");
        assert_eq!(result[1], "Hash");
        assert_eq!(result[2], "hash");
        assert_eq!(result.len(), 1 + 1 + 1 + 100 + 31);
    }

    #[test]
    fn unknown_rules_and_budget_overruns_are_rejected() {
        assert!(mutate_candidates(vec!["x"], &["unknown".to_string()], 100).is_err());
        assert!(mutate_candidates(
            vec!["x"],
            &["unknown".to_string(), "all".to_string()],
            500,
        ).is_err());
        assert!(mutate_candidates(
            vec!["x"],
            &["all".to_string(), "unknown".to_string()],
            500,
        ).is_err());
        assert!(mutate_candidates(vec!["x"], &["append-digits".to_string()], 10).is_err());
        assert!(mutate_candidates(vec!["x"], &[], 0).is_err());
    }

    #[test]
    fn duplicate_words_and_rules_do_not_duplicate_candidates() {
        let rules = vec!["upper".to_string(), "upper".to_string()];
        let result = mutate_candidates(vec!["hash", "hash"], &rules, 100).unwrap();
        assert_eq!(result, vec!["hash", "HASH"]);
    }
}
