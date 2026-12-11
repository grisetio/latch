//! Minimal launchd plist reader that recovers `latchd --config <path>` from `ProgramArguments`,
//! whether the arguments are separate `<string>` entries or a wrapped shell command such as
//! Home Manager's `/bin/sh -c "/bin/wait4path /nix/store && exec … latchd --config …"`.

use std::path::{Path, PathBuf};

/// Returns the `latchd` config path named by a launchd plist, preferring `ProgramArguments`
/// and falling back to `EnvironmentVariables.LATCH_CONFIG`.
pub fn extract_config_from_plist(xml: &str) -> Option<PathBuf> {
    if let Some(argv) = program_arguments(xml)
        && let Some(cfg) = config_from_argv(&argv)
    {
        return Some(PathBuf::from(cfg));
    }
    environment_variable(xml, "LATCH_CONFIG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Returns the decoded `<string>` entries of the top-level `ProgramArguments` array.
pub fn program_arguments(xml: &str) -> Option<Vec<String>> {
    let (_, after_key) = xml.split_once("<key>ProgramArguments</key>")?;
    let after_open = after_key.trim_start().strip_prefix("<array>")?;
    let (array_body, _) = after_open.split_once("</array>")?;
    plist_strings(array_body)
}

fn environment_variable(xml: &str, name: &str) -> Option<String> {
    let (_, after_key) = xml.split_once("<key>EnvironmentVariables</key>")?;
    let after_open = after_key.trim_start().strip_prefix("<dict>")?;
    let (dict_body, _) = after_open.split_once("</dict>")?;
    let needle = format!("<key>{}</key>", xml_escape(name));
    let (_, after_name) = dict_body.split_once(needle.as_str())?;
    let value = after_name.trim_start().strip_prefix("<string>")?;
    let (raw, _) = value.split_once("</string>")?;
    xml_unescape(raw)
}

fn plist_strings(body: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some((_, after_open)) = rest.split_once("<string>") {
        let (raw, after_close) = after_open.split_once("</string>")?;
        out.push(xml_unescape(raw)?);
        rest = after_close;
    }
    Some(out)
}

/// Decodes the five predefined XML entities plus decimal and hex character references.
pub fn xml_unescape(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((before, after_amp)) = rest.split_once('&') {
        out.push_str(before);
        let (entity, after_entity) = after_amp.split_once(';')?;
        let decoded = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            other => {
                let code = if let Some(hex) = other
                    .strip_prefix("#x")
                    .or_else(|| other.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok()?
                } else {
                    other.strip_prefix('#')?.parse::<u32>().ok()?
                };
                char::from_u32(code)?
            }
        };
        out.push(decoded);
        rest = after_entity;
    }
    out.push_str(rest);
    Some(out)
}

/// Escapes text for a plist `<string>` or `<key>` element.
pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ShellToken {
    Word(String),
    Operator,
}

/// Splits a POSIX shell command line into words and unquoted control operators
/// (`&&`, `||`, `;`, `|`, `&`). Returns `None` on unbalanced quotes or a trailing escape.
fn shell_tokens(cmd: &str) -> Option<Vec<ShellToken>> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = cmd.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => word.push(c),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => {
                            let next = chars.next()?;
                            if matches!(next, '"' | '\\' | '$' | '`') {
                                word.push(next);
                            } else if next != '\n' {
                                word.push('\\');
                                word.push(next);
                            }
                        }
                        c => word.push(c),
                    }
                }
            }
            '\\' => {
                let next = chars.next()?;
                if next != '\n' {
                    in_word = true;
                    word.push(next);
                }
            }
            '&' | '|' | ';' | '\n' => {
                if in_word {
                    tokens.push(ShellToken::Word(std::mem::take(&mut word)));
                    in_word = false;
                }
                if matches!(ch, '&' | '|') && chars.peek() == Some(&ch) {
                    let _ = chars.next();
                }
                tokens.push(ShellToken::Operator);
            }
            c if c.is_whitespace() => {
                if in_word {
                    tokens.push(ShellToken::Word(std::mem::take(&mut word)));
                    in_word = false;
                }
            }
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    if in_word {
        tokens.push(ShellToken::Word(word));
    }
    Some(tokens)
}

fn basename(word: &str) -> &str {
    Path::new(word)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(word)
}

fn is_shell(word: &str) -> bool {
    matches!(basename(word), "sh" | "bash" | "zsh" | "dash" | "ksh")
}

fn is_latchd(word: &str) -> bool {
    basename(word) == "latchd"
}

/// Scans the arguments following a `latchd` program word for `--config <path>`,
/// `--config=<path>`, `-c <path>`, or `-c<path>`.
fn config_after_latchd(args: &[String]) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--config" || arg == "-c" {
            return iter.next().filter(|v| !v.is_empty()).cloned();
        }
        if let Some(v) = arg.strip_prefix("--config=") {
            return Some(v.to_owned()).filter(|v| !v.is_empty());
        }
        if let Some(v) = arg.strip_prefix("-c")
            && !v.is_empty()
            && !v.starts_with('-')
        {
            return Some(v.to_owned());
        }
    }
    None
}

fn config_from_shell_command(cmd: &str) -> Option<String> {
    let tokens = shell_tokens(cmd)?;
    let mut segment: Vec<String> = Vec::new();
    let mut segments: Vec<Vec<String>> = Vec::new();
    for token in tokens {
        match token {
            ShellToken::Word(w) => segment.push(w),
            ShellToken::Operator => segments.push(std::mem::take(&mut segment)),
        }
    }
    segments.push(segment);
    segments
        .iter()
        .find_map(|seg| config_from_argv_strict(seg.as_slice()))
        .or_else(|| {
            segments
                .iter()
                .find_map(|seg| config_from_argv_fallback(seg.as_slice()))
        })
}

fn config_from_argv_strict(argv: &[String]) -> Option<String> {
    let mut words = argv
        .iter()
        .skip_while(|w| matches!(w.as_str(), "exec" | "env" | "nohup"));
    let program = words.next()?;
    let rest: Vec<String> = words.cloned().collect();
    if is_latchd(program) {
        return config_after_latchd(&rest);
    }
    if is_shell(program) {
        let mut iter = rest.iter();
        while let Some(arg) = iter.next() {
            if arg == "-c" {
                return iter.next().and_then(|cmd| config_from_shell_command(cmd));
            }
        }
        return None;
    }
    if let Some(pos) = rest.iter().position(|w| is_latchd(w)) {
        return config_after_latchd(rest.get(pos.saturating_add(1)..).unwrap_or_default());
    }
    None
}

fn config_from_argv_fallback(argv: &[String]) -> Option<String> {
    let mut words = argv
        .iter()
        .skip_while(|w| matches!(w.as_str(), "exec" | "env" | "nohup"));
    let _program = words.next()?;
    let rest: Vec<String> = words.cloned().collect();
    rest.iter().enumerate().find_map(|(i, arg)| {
        if arg == "--config" {
            rest.get(i.saturating_add(1))
                .filter(|v| !v.is_empty())
                .cloned()
        } else {
            arg.strip_prefix("--config=")
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        }
    })
}

/// Recovers the `latchd` config path from a launchd/systemd style argv, descending into
/// `sh -c <command>` wrappers.
pub fn config_from_argv(argv: &[String]) -> Option<String> {
    config_from_argv_strict(argv).or_else(|| config_from_argv_fallback(argv))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HM_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>EnvironmentVariables</key>
	<dict>
		<key>HOME</key>
		<string>/Users/alice</string>
		<key>PATH</key>
		<string>/nix/store/aaa-age-1.3.2/bin:/usr/bin:/bin</string>
	</dict>
	<key>Label</key>
	<string>org.nix-community.home.latchd</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/sh</string>
		<string>-c</string>
		<string>/bin/wait4path /nix/store &amp;&amp; exec /nix/store/yyy-latch-0.1.0/bin/latchd --config /nix/store/zzz-latch.toml</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>"#;

    fn plist_with_args(args: &[&str]) -> String {
        let strings: String = args
            .iter()
            .map(|a| format!("\t\t<string>{}</string>\n", xml_escape(a)))
            .collect();
        format!(
            "<plist version=\"1.0\">\n<dict>\n\t<key>ProgramArguments</key>\n\t<array>\n{strings}\t</array>\n</dict>\n</plist>\n"
        )
    }

    #[test]
    fn home_manager_wait4path_wrapper_yields_config() {
        assert_eq!(
            extract_config_from_plist(HM_PLIST),
            Some(PathBuf::from("/nix/store/zzz-latch.toml"))
        );
    }

    #[test]
    fn home_manager_wrapper_with_quoted_paths_containing_spaces() {
        let cmd = "/bin/wait4path /nix/store && exec '/Applications/My Latch/bin/latchd' --config \"/Users/alice/My Configs/latch \\\"v2\\\".toml\"";
        let xml = plist_with_args(&["/bin/sh", "-c", cmd]);
        assert!(xml.contains("&amp;&amp;"));
        assert!(xml.contains("&quot;"));
        assert!(xml.contains("&apos;"));
        assert_eq!(
            extract_config_from_plist(&xml),
            Some(PathBuf::from("/Users/alice/My Configs/latch \"v2\".toml"))
        );
    }

    #[test]
    fn wrapper_with_equals_form_and_semicolon_operator() {
        let cmd = "cd /tmp;exec env /opt/latch/bin/latchd --config=/etc/latch/my\\ latch.toml";
        let xml = plist_with_args(&["/bin/bash", "-c", cmd]);
        assert_eq!(
            extract_config_from_plist(&xml),
            Some(PathBuf::from("/etc/latch/my latch.toml"))
        );
    }

    #[test]
    fn direct_string_arguments_yield_config() {
        let xml = plist_with_args(&["/opt/bin/latchd", "--config", "/opt/etc/latch.toml"]);
        assert_eq!(
            extract_config_from_plist(&xml),
            Some(PathBuf::from("/opt/etc/latch.toml"))
        );
        let xml = plist_with_args(&["/opt/bin/latchd", "--config=/opt/etc/a b.toml"]);
        assert_eq!(
            extract_config_from_plist(&xml),
            Some(PathBuf::from("/opt/etc/a b.toml"))
        );
        let xml = plist_with_args(&["/opt/bin/latchd", "-c", "/opt/etc/short.toml"]);
        assert_eq!(
            extract_config_from_plist(&xml),
            Some(PathBuf::from("/opt/etc/short.toml"))
        );
        let xml = plist_with_args(&["/opt/bin/latchd", "--config", "/a/R&amp;D <x>.toml"]);
        assert_eq!(
            extract_config_from_plist(&xml),
            Some(PathBuf::from("/a/R&amp;D <x>.toml"))
        );
    }

    #[test]
    fn shell_dash_c_is_not_mistaken_for_latchd_config() {
        let xml = plist_with_args(&["/bin/sh", "-c", "exec /usr/bin/true"]);
        assert_eq!(extract_config_from_plist(&xml), None);
    }

    #[test]
    fn falls_back_to_latch_config_environment_variable() {
        let xml = "<plist><dict><key>EnvironmentVariables</key><dict><key>LATCH_CONFIG</key><string>/x/latch &amp; co.toml</string></dict><key>ProgramArguments</key><array><string>/bin/latchd</string></array></dict></plist>";
        assert_eq!(
            extract_config_from_plist(xml),
            Some(PathBuf::from("/x/latch & co.toml"))
        );
    }

    #[test]
    fn unbalanced_quotes_and_unknown_entities_are_rejected() {
        let xml = plist_with_args(&["/bin/sh", "-c", "exec latchd --config '/unterminated"]);
        assert_eq!(extract_config_from_plist(&xml), None);
        assert_eq!(xml_unescape("a &bogus; b"), None);
        assert_eq!(xml_unescape("&#65;&#x42;").as_deref(), Some("AB"));
    }
}
