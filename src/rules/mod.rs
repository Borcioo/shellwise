//! Rules run over the IR of one command.

use std::cell::OnceCell;

use crate::config::Config;
use crate::fs::SharedFs;
use crate::fs::assigned::Assigned;
use crate::fs::resolve::{self, Alias, Location};
use crate::ir::{EnvView, Script};
use crate::level::Finding;
use crate::parse::ParseError;
use crate::{CheckInput, Deadline, Origin};

pub mod bash_lint;
pub mod delete;
pub mod git;
pub mod host;
pub mod length;
pub mod marker;
pub mod parse_error;
pub mod ps_var_colon;

pub mod hang;
pub mod wait_loop;

pub mod inline_length;

pub mod pwsh_lint;

pub struct Ctx<'a> {
    pub input: &'a CheckInput<'a>,
    /// Empty when the parse failed; `parse_error` then holds why.
    pub script: &'a Script,
    pub parse_error: Option<&'a ParseError>,
    pub cfg: &'a Config,
    /// Shared so a bounded call can hand it to a worker thread that may outlive the check.
    pub fs: &'a SharedFs,
    pub deadline: &'a Deadline,
    /// What the delete and git rules both read of `input` and `script`; empty in a new `Ctx`.
    pub memo: Memo,
}

/// Values a rule computes from its `Ctx`'s input and script alone, kept for the next rule on the
/// same `Ctx`. Nothing in them reads the file system or the deadline.
#[derive(Default)]
pub struct Memo {
    /// The environment with the command's assignments marked, and the names with several values
    /// (`delete::Scene::new`).
    pub(crate) assigned: OnceCell<(EnvView, Vec<Assigned>)>,
    /// The location before the first statement, the script and text read, no disk in use
    /// (`delete::Scene::location`).
    pub(crate) location: OnceCell<Location>,
    /// `script_aliases` of the script in its shell's dialect (`Ctx::aliases`).
    pub(crate) aliases: OnceCell<Vec<Alias>>,
}

impl Ctx<'_> {
    /// The aliases this Ctx's script defines, read in the dialect of `input.shell`
    /// (`resolve::script_aliases`), built on the first call. A `Memo` belongs to one `Ctx`, so
    /// the table is keyed by its script and shell.
    pub(crate) fn aliases(&self) -> &[Alias] {
        self.memo
            .aliases
            .get_or_init(|| resolve::script_aliases(self.script, delete::is_pwsh(self.input.shell)))
    }
}

/// Which texts a rule checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    CommandLine,
    File,
    Both,
}

impl Scope {
    pub fn covers(self, origin: Origin) -> bool {
        match self {
            Scope::Both => true,
            Scope::CommandLine => origin != Origin::File,
            Scope::File => origin == Origin::File,
        }
    }
}

pub trait Rule {
    fn id(&self) -> &'static str;
    fn scope(&self) -> Scope {
        Scope::Both
    }
    fn check(&self, ctx: &Ctx, out: &mut Vec<Finding>);
}

/// The rules on the raw text, run before any size cap and before the parse: their context has an
/// empty script and no parse error.
pub fn length_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(length::TooLong),
        Box::new(inline_length::InlineScriptRule),
        #[cfg(feature = "testhooks")]
        Box::new(testhooks::LengthHook),
    ]
}

/// Every rule, in the order they run.
pub fn all() -> Vec<Box<dyn Rule>> {
    let mut rules: Vec<Box<dyn Rule>> = vec![
        Box::new(parse_error::ParseErrorRule),
        Box::new(parse_error::ParseErrorDestructiveRule),
        Box::new(delete::DeleteRule),
        Box::new(git::GitRule),
        Box::new(ps_var_colon::PsVarColon),
    ];
    rules.extend(bash_lint::rules());
    rules.extend(pwsh_lint::rules());
    rules.push(Box::new(hang::HangRule));
    rules.push(Box::new(hang::AliasShadowRule));
    rules.push(Box::new(wait_loop::WaitLoopRule));
    rules.push(Box::new(wait_loop::FollowRule));
    #[cfg(feature = "testhooks")]
    rules.push(Box::new(testhooks::TestHook));
    rules
}

/// Test-only behaviour selected by `SHELLWISE_TESTHOOK`: `panic` panics inside the rule, `sleep`
/// blocks for a minute, `length` makes a length rule fire and `length-panic` panics in it.
/// Compiled only with the `testhooks` feature.
#[cfg(feature = "testhooks")]
pub mod testhooks {
    use super::*;

    pub fn mode() -> String {
        std::env::var("SHELLWISE_TESTHOOK").unwrap_or_default()
    }

    /// Whether `m` is one of the comma-separated modes, so two faults can be combined.
    pub fn active(m: &str) -> bool {
        mode().split(',').any(|x| x == m)
    }

    pub struct TestHook;

    impl Rule for TestHook {
        fn id(&self) -> &'static str {
            "testhook"
        }

        fn check(&self, ctx: &Ctx, out: &mut Vec<Finding>) {
            if active("slow") {
                std::thread::sleep(std::time::Duration::from_secs(1));
                out.push(Finding {
                    rule: "testhook-done",
                    level: crate::level::Level::Warn,
                    message: "the analysis finished".to_string(),
                    fix: None,
                    span: crate::level::Span::default(),
                });
            } else if active("panic") || active("panic-scan-sleep") {
                panic!("testhook: panic inside a rule");
            } else if active("sleep") {
                std::thread::sleep(std::time::Duration::from_secs(60));
            } else if active("recurse") {
                let depth = ctx.input.command.bytes().filter(|&b| b == b'(').count();
                std::hint::black_box(recurse(depth));
            }
        }
    }

    /// A length rule that fires on any text in the `length` mode.
    pub struct LengthHook;

    impl Rule for LengthHook {
        fn id(&self) -> &'static str {
            "testhook-length"
        }

        fn check(&self, _ctx: &Ctx, out: &mut Vec<Finding>) {
            if active("length-panic") {
                panic!("testhook: panic inside a length rule");
            }
            if active("length") {
                out.push(Finding {
                    rule: "testhook-length",
                    level: crate::level::Level::Break,
                    message: "the length hook fired".to_string(),
                    fix: Some("unset SHELLWISE_TESTHOOK".to_string()),
                    span: crate::level::Span::default(),
                });
            }
        }
    }

    /// About 1 KB of stack per level, as a recursive lowering of nested groups would use.
    fn recurse(depth: usize) -> u8 {
        let frame = std::hint::black_box([depth as u8; 1024]);
        if depth == 0 {
            return frame[0];
        }
        recurse(depth - 1).wrapping_add(frame[depth % 1024])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_covers_its_origins() {
        let table = [
            (Scope::Both, Origin::CommandLine, true),
            (Scope::Both, Origin::File, true),
            (Scope::CommandLine, Origin::CommandLine, true),
            (Scope::CommandLine, Origin::File, false),
            (Scope::File, Origin::File, true),
            (Scope::File, Origin::CommandLine, false),
            (Scope::Both, Origin::PrewrittenCommandLine, true),
            (Scope::CommandLine, Origin::PrewrittenCommandLine, true),
            (Scope::File, Origin::PrewrittenCommandLine, false),
        ];
        for (scope, origin, want) in table {
            assert_eq!(scope.covers(origin), want, "{scope:?} {origin:?}");
        }
    }
}
