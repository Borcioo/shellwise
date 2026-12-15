//! The allow marker: a real trailing comment `# shellwise: allow` at the very end of the command
//! confirms it; any other text is only a comment. It downgrades `break`
//! and `danger` findings to `ok` and never touches `critical`, the host-limit rules (F7: the
//! text is too long for the host whatever the agent means) or a failed analysis (without a
//! parse nothing shows the marker is a comment). Text inside a string, a heredoc or a
//! here-string is no comment, so the parsers never report it.
//!
//! The marker means that whoever adds it has read the finding. In a command written in advance
//! (`Origin::PrewrittenCommandLine`) it cannot mean that, so `apply` does not run there and no Fix
//! line offers it (`without_advice`).

use crate::ir::{Comment, Script};
use crate::level::{Level, Verdict};
use crate::rules::delete::CONFIRM_FIX;

/// The marker text after `#`, as written.
pub const MARKER: &str = "shellwise: allow";

/// Rules the marker never downgrades: the host limits (`too-long`, `inline-script-too-long`)
/// and the two failure rules.
const NOT_CONFIRMABLE: [&str; 5] = [
    super::length::TOO_LONG,
    // Task 31's rule; its constant replaces this text when it lands.
    "inline-script-too-long",
    super::parse_error::PARSE_ERROR,
    super::parse_error::PARSE_ERROR_DESTRUCTIVE,
    crate::ANALYSIS_INCOMPLETE,
];

/// The clause a critical delete's message ends with (`delete.rs`).
const CANNOT_CONFIRM: &str = ", and the allow marker cannot confirm it";

/// What a Fix line says in place of `CONFIRM_FIX` where the marker has no effect.
const OWN_CALL_FIX: &str = "if this is intended, run the command yourself in a call of its own, without an allow marker (it has no effect here)";

/// What stands in a finding's text for the marker the command's author wrote.
const MARKER_REMOVED: &str = "(allow marker removed)";

fn is_marker(c: &Comment, command: &str) -> bool {
    let text = c.text.strip_prefix('#').unwrap_or("").trim();
    c.trailing
        && text == MARKER
        && command
            .get(c.span.end..)
            .is_some_and(|rest| rest.trim().is_empty())
}

/// The command ends with the marker as a trailing comment.
pub fn is_marked(script: &Script, command: &str) -> bool {
    script.comments.iter().any(|c| is_marker(c, command))
}

/// The verdict on a command in which the marker has no effect: every level stands, and no Fix line
/// advises the marker. A rule may write the command back into its Fix line, so the author's own
/// marker is taken out of it too: run as given on PreToolUse, that line would confirm itself.
pub fn without_advice(mut verdict: Verdict) -> Verdict {
    for f in &mut verdict.findings {
        f.message = f.message.replace(MARKER, MARKER_REMOVED);
        if let Some(fix) = &mut f.fix {
            *fix = fix
                .replace(CONFIRM_FIX, OWN_CALL_FIX)
                .replace(MARKER, MARKER_REMOVED);
        }
    }
    verdict
}

/// The verdict once the marker is read. `parse_failed`: the text did not parse, so the script
/// holds no comment the marker could be; the verdict stays as it is.
pub fn apply(script: &Script, command: &str, parse_failed: bool, verdict: Verdict) -> Verdict {
    if parse_failed || !is_marked(script, command) {
        return verdict;
    }
    let findings = verdict
        .findings
        .into_iter()
        .map(|mut f| {
            if matches!(f.level, Level::Break | Level::Danger) && !NOT_CONFIRMABLE.contains(&f.rule)
            {
                f.level = Level::Ok;
                // A critical finding a config lowered to danger says the marker cannot confirm it.
                let message = f.message.replace(CANNOT_CONFIRM, "");
                f.message = format!("{message} (confirmed by the trailing allow marker)");
            }
            f
        })
        .collect();
    Verdict::new(findings)
}
