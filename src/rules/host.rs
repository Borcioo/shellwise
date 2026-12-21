//! What the agent host does to a command on its way to the shell, by the host's version.
//!
//! Claude Code names itself to its hooks and tools in `AI_AGENT`
//! (`claude-code_2-1-354_harness`, `claude-code_2-1-354_agent`).

use crate::ir::EnvView;

/// The variable a host names itself in.
pub const HOST: &str = "AI_AGENT";
/// A key no shell variable can have: `resolve::env_view` sets it when `HOST` names such a host, so
/// `$AI_AGENT` in a command still never resolves.
pub const WHOLE_TEXT_SEEN: &str = "\0whole-text";

const CLAUDE_CODE: &str = "claude-code_";

/// The first Claude Code version whose Bash tool on Windows hands Git Bash the command as written:
/// long commands arrive whole since 2.1.335 to 2.1.337 (by plan and provider), `\\` stays `\\`
/// since 2.1.340.
const WHOLE_TEXT: [u32; 3] = [2, 1, 340];

/// True when the environment came from a host that passes Bash text unchanged.
pub fn passes_bash_text_whole(env: &EnvView) -> bool {
    env.get(WHOLE_TEXT_SEEN).is_some()
}

/// True when the value of `HOST` names a Claude Code that passes Bash text unchanged. An unknown
/// host, or a version that does not read as three numbers, is false: the rules then stay on.
pub fn is_whole_text_host(agent: &str) -> bool {
    claude_code_version(agent).is_some_and(|v| v >= WHOLE_TEXT)
}

fn claude_code_version(agent: &str) -> Option<[u32; 3]> {
    let version = agent.strip_prefix(CLAUDE_CODE)?.split('_').next()?;
    let mut parts = version.split('-').map(|p| p.parse::<u32>().ok());
    let read = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(read)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::fs::resolve::env_view;
    use crate::rules::{bash_lint::BACKSLASH_COLLAPSE, length::TOO_LONG};
    use crate::{AnalyseInput, BashProfile, Deadline, Origin, Os, Shell, analyse};

    /// The environment a rule gets for a hook process with this `AI_AGENT`.
    fn hook_env(agent: Option<&str>) -> EnvView {
        let vars = agent.map(|a| (HOST.to_string(), a.to_string()));
        let env = env_view(Shell::Bash(BashProfile::GitBash), Os::Windows, vars);
        assert_eq!(env.get(HOST), None, "$AI_AGENT stays unresolved");
        env
    }

    #[test]
    fn only_a_claude_code_from_2_1_340_on_passes_the_text_whole() {
        for (agent, whole) in [
            (Some("claude-code_2-1-354_harness"), true),
            (Some("claude-code_2-1-340_agent"), true),
            (Some("claude-code_2-2-0_harness"), true),
            (Some("claude-code_3-0-0"), true),
            (Some("claude-code_2-1-339_harness"), false),
            (Some("claude-code_2-0-999_harness"), false),
            (Some("claude-code_1-9-999_harness"), false),
            (Some("claude-code_2-1_harness"), false),
            (Some("claude-code_2-1-354-beta_harness"), false),
            (Some("claude-code_2-1-x_harness"), false),
            (Some("other-agent_9-9-999_harness"), false),
            (Some(""), false),
            (None, false),
        ] {
            assert_eq!(passes_bash_text_whole(&hook_env(agent)), whole, "{agent:?}");
        }
    }

    /// Both rules that describe the old Bash tool ask the host, and stay on for an unknown one.
    #[test]
    fn the_two_text_rules_are_silent_only_on_such_a_host() {
        let long = format!("echo {}", "a".repeat(8000));
        for (rule, command) in [
            (BACKSLASH_COLLAPSE, r"printf '%s' 'a\\b'"),
            (TOO_LONG, long.as_str()),
        ] {
            for (agent, fires) in [
                (None, true),
                (Some("claude-code_2-1-339_harness"), true),
                (Some("claude-code_2-1-340_harness"), false),
            ] {
                let input = AnalyseInput {
                    bytes: command.as_bytes(),
                    shell: Shell::Bash(BashProfile::GitBash),
                    os: Os::Windows,
                    cwd: None,
                    env: hook_env(agent),
                    origin: Origin::CommandLine,
                    problem: None,
                };
                let deadline = Deadline::new(std::time::Instant::now(), 8000);
                let verdict = analyse(&input, &Config::default(), &deadline);
                assert_eq!(
                    verdict.findings.iter().any(|f| f.rule == rule),
                    fires,
                    "{rule} on {agent:?}"
                );
            }
        }
    }
}
