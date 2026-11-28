//! GitHub Actions annotation output (`--format github`).
//!
//! Findings become workflow commands that the Actions runner turns into
//! annotations on the right file and line. Every value that can come from a
//! workflow file (paths, evidence, parser error messages) is escaped, so
//! untrusted YAML cannot end a command, start another one, or add properties.

use std::io::{self, Write};

use super::{Report, Severity};

/// Writes one `::error` (high) or `::warning` (medium) command per finding, one
/// `::error` per file that could not be analyzed, and a plain summary line.
pub(crate) fn write_github(output: &mut impl Write, report: &Report) -> io::Result<()> {
    for finding in &report.findings {
        let level = match finding.severity {
            Severity::High => "error",
            Severity::Medium => "warning",
        };
        let message = format!(
            "{}\nEvidence: {}\nGuidance: {}",
            finding.rationale, finding.evidence, finding.remediation
        );
        writeln!(
            output,
            "::{level} file={},line={},title={}::{}",
            escape_property(&annotation_path(&finding.file)),
            finding.line.max(1),
            escape_property(&format!(
                "workflow-trust-check {} ({:?})",
                finding.rule, finding.severity
            )),
            escape_data(&message)
        )?;
    }
    for error in &report.errors {
        writeln!(
            output,
            "::error file={},title={}::{}",
            escape_property(&annotation_path(&error.file)),
            escape_property("workflow-trust-check could not analyze this file"),
            escape_data(&error.message)
        )?;
    }
    writeln!(
        output,
        "workflow-trust-check: scanned {} workflow file(s); {} finding(s). {}",
        report.scanned_files,
        report.findings.len(),
        report.disclaimer
    )?;
    output.flush()
}

/// Annotation paths are relative to the repository root on GitHub: use `/`
/// and drop a leading `./`.
fn annotation_path(file: &str) -> String {
    let path = file.replace('\\', "/");
    path.strip_prefix("./").unwrap_or(&path).to_owned()
}

/// Escapes workflow-command message data like the Actions toolkit does (`%`,
/// CR and LF), and shows any other control or line-separator character as a
/// visible `\u{..}`, so it cannot change how the runner splits or displays
/// lines.
fn escape_data(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            _ => push_visible(&mut out, ch),
        }
    }
    out
}

/// Escapes a workflow-command property value: like message data, plus `:` and
/// `,`, which would otherwise end the property list or start a new property.
fn escape_property(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            ':' => out.push_str("%3A"),
            ',' => out.push_str("%2C"),
            _ => push_visible(&mut out, ch),
        }
    }
    out
}

fn push_visible(out: &mut String, ch: char) {
    if (ch.is_control() && ch != '\t') || matches!(ch, '\u{2028}' | '\u{2029}') {
        out.push_str(&format!("\\u{{{:04x}}}", ch as u32));
    } else {
        out.push(ch);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DISCLAIMER, FileError, Finding};

    fn finding(file: &str, line: usize, severity: Severity, evidence: &str) -> Finding {
        Finding {
            rule: "unpinned-third-party-action",
            severity,
            file: file.to_owned(),
            line,
            evidence: evidence.to_owned(),
            rationale: "Why it matters.".to_owned(),
            remediation: "What to do.".to_owned(),
        }
    }

    fn render(findings: Vec<Finding>, errors: Vec<FileError>) -> String {
        let report = Report {
            scanned_files: 1,
            findings,
            errors,
            disclaimer: DISCLAIMER,
        };
        let mut out = Vec::new();
        write_github(&mut out, &report).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// The runner reads `::name props::message`, splitting at the first `::`
    /// after the name; `::` inside the message is plain text. So the property
    /// list must contain only our keys, with no raw `,` or `:` in any value.
    fn assert_properties(line: &str) {
        let rest = &line[2..];
        let end = rest.find("::").expect("no :: after the command");
        let (_, props) = rest[..end].split_once(' ').expect("no properties");
        let keys: Vec<&str> = props
            .split(',')
            .map(|p| p.split_once('=').expect("property without =").0)
            .collect();
        assert!(
            keys == ["file", "line", "title"] || keys == ["file", "title"],
            "unexpected properties {keys:?} in {line}"
        );
    }

    /// Every output line is one of ours: an annotation we wrote or the summary.
    fn assert_only_our_lines(output: &str, annotations: usize) {
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), annotations + 1, "{output}");
        for line in &lines[..annotations] {
            assert!(
                line.starts_with("::error file=") || line.starts_with("::warning file="),
                "unexpected line: {line}"
            );
            assert_properties(line);
        }
        assert!(lines[annotations].starts_with("workflow-trust-check: scanned "));
    }

    #[test]
    fn percent_signs_are_escaped_first() {
        assert_eq!(escape_data("100% sure"), "100%25 sure");
        assert_eq!(escape_data("%0A"), "%250A");
        assert_eq!(escape_property("%2C"), "%252C");
    }

    #[test]
    fn carriage_returns_and_line_feeds_cannot_end_the_command() {
        assert_eq!(escape_data("a\r\nb\nc\rd"), "a%0D%0Ab%0Ac%0Dd");
        assert_eq!(escape_property("a\r\nb"), "a%0D%0Ab");
    }

    #[test]
    fn commas_and_colons_are_escaped_only_in_properties() {
        assert_eq!(escape_property("a,b:c"), "a%2Cb%3Ac");
        assert_eq!(escape_data("a,b:c::d"), "a,b:c::d");
    }

    #[test]
    fn other_control_and_separator_characters_become_visible() {
        assert_eq!(escape_data("\u{1b}[2J"), "\\u{001b}[2J");
        assert_eq!(
            escape_data("a\u{2028}b\u{2029}c\u{85}d"),
            "a\\u{2028}b\\u{2029}c\\u{0085}d"
        );
        assert_eq!(escape_data("\u{0}\u{7f}"), "\\u{0000}\\u{007f}");
        assert_eq!(escape_data("tab\there"), "tab\there");
        assert_eq!(escape_data("työnkulku – ✓"), "työnkulku – ✓");
    }

    #[test]
    fn unusual_paths_are_normalised_and_escaped() {
        assert_eq!(
            annotation_path("./.github/workflows/ci.yml"),
            ".github/workflows/ci.yml"
        );
        assert_eq!(
            annotation_path(".github\\workflows\\ci.yml"),
            ".github/workflows/ci.yml"
        );
        let out = render(
            vec![finding(
                "C:\\repo\\.github\\workflows\\odd, name:x %20.yml",
                3,
                Severity::Medium,
                "x",
            )],
            vec![],
        );
        assert!(
            out.starts_with(
                "::warning file=C%3A/repo/.github/workflows/odd%2C name%3Ax %2520.yml,line=3,"
            ),
            "{out}"
        );
        assert_only_our_lines(&out, 1);
    }

    #[test]
    fn severity_maps_to_annotation_level() {
        let out = render(
            vec![
                finding("a.yml", 1, Severity::High, "x"),
                finding("a.yml", 2, Severity::Medium, "y"),
            ],
            vec![],
        );
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("::error file=a.yml,line=1,title=workflow-trust-check unpinned-third-party-action (High)::"));
        assert!(lines[1].starts_with("::warning file=a.yml,line=2,title=workflow-trust-check unpinned-third-party-action (Medium)::"));
        assert!(lines[2].ends_with(DISCLAIMER));
    }

    #[test]
    fn message_keeps_rationale_evidence_and_guidance() {
        let out = render(
            vec![finding(
                "a.yml",
                7,
                Severity::High,
                "${{ github.event.issue.title }}",
            )],
            vec![],
        );
        assert!(out.contains("::Why it matters.%0AEvidence: ${{ github.event.issue.title }}%0AGuidance: What to do.\n"), "{out}");
    }

    #[test]
    fn malicious_evidence_cannot_forge_commands() {
        let attacks = [
            "x\n::error file=forged.yml,line=1::forged",
            "x\r::warning::forged",
            "x%0A::error::forged",
            "x\u{2028}::error::forged",
            "x\n::add-mask::secret\n::stop-commands::token",
            "x,line=99,title=forged::",
        ];
        for attack in attacks {
            let out = render(vec![finding("a.yml", 1, Severity::High, attack)], vec![]);
            assert_only_our_lines(&out, 1);
            assert!(out.starts_with("::error file=a.yml,line=1,title="), "{out}");
            assert!(
                !out.contains("\n::add-mask")
                    && !out.contains("\n::stop-commands")
                    && !out.contains("\n::warning")
            );
        }
    }

    #[test]
    fn line_zero_is_reported_as_line_one() {
        let out = render(vec![finding("a.yml", 0, Severity::Medium, "x")], vec![]);
        assert!(out.starts_with("::warning file=a.yml,line=1,"), "{out}");
    }

    #[test]
    fn files_that_could_not_be_analyzed_are_annotated() {
        let out = render(
            vec![],
            vec![FileError {
                file: "bad,file.yml".to_owned(),
                message: "invalid YAML: found\n::error::forged".to_owned(),
            }],
        );
        assert!(out.starts_with("::error file=bad%2Cfile.yml,title=workflow-trust-check could not analyze this file::invalid YAML: found%0A::error::forged\n"), "{out}");
        assert_only_our_lines(&out, 1);
    }
}
