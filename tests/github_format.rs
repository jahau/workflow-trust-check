//! End-to-end tests for `--format github`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn run_in(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_workflow-trust-check"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// Every line is an annotation we wrote (`::error file=` / `::warning file=`
/// with only our properties) or the final summary line.
fn assert_well_formed(text: &str) -> usize {
    let lines: Vec<&str> = text.lines().collect();
    let (summary, annotations) = lines.split_last().expect("no output");
    assert!(
        summary.starts_with("workflow-trust-check: scanned "),
        "{summary}"
    );
    for line in annotations {
        assert!(
            line.starts_with("::error file=") || line.starts_with("::warning file="),
            "unexpected line: {line}"
        );
        // The runner splits at the first `::` after the command name; `::` in
        // the message is plain text. The property list must hold only our keys.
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
        assert!(!line.contains('\r'), "{line}");
    }
    annotations.len()
}

#[test]
fn one_annotation_per_finding_with_file_and_line() {
    let fixtures = root().join("tests").join("fixtures");
    for entry in fs::read_dir(&fixtures).unwrap() {
        let path = entry.unwrap().path();
        let rel = path
            .strip_prefix(root())
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/");
        let json = run_in(root(), &["--format", "json", &rel]);
        if json.status.code() != Some(0) {
            continue; // fixtures that are expected to fail parsing are covered below
        }
        let findings: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        let findings = findings["findings"].as_array().unwrap();
        let github = run_in(root(), &["--format", "github", &rel]);
        assert_eq!(github.status.code(), Some(0), "{rel}");
        let text = stdout(&github);
        assert_eq!(assert_well_formed(&text), findings.len(), "{rel}");
        for (line, finding) in text.lines().zip(findings) {
            let level = if finding["severity"] == "high" {
                "error"
            } else {
                "warning"
            };
            let expected = format!("::{level} file={},line={},", rel, finding["line"]);
            assert!(
                line.starts_with(&expected),
                "{line} does not start with {expected}"
            );
        }
    }
}

#[test]
fn hostile_yaml_cannot_inject_workflow_commands() {
    let rel = "tests/fixtures/annotation-injection.yml";
    let output = run_in(root(), &["--format", "github", rel]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert_eq!(assert_well_formed(&text), 4, "{text}");
    assert!(text.contains(
        "Evidence: evil-org/act@v1%0A::error file=forged.yml,line=1::forged annotation%0A"
    ));
    assert!(text.contains("evil-org/other@main%250A::warning::forged via percent, colon: comma"));
    assert!(text.contains("evil-org/esc@v2\\u{001b}[2J%0D::add-mask::secret"));
    for forged in [
        "\n::error file=forged",
        "\n::warning::forged",
        "\n::add-mask::",
    ] {
        assert!(
            !text.contains(forged),
            "forged command reached its own line: {forged:?}"
        );
    }
}

#[test]
fn other_formats_and_exit_codes_are_unchanged() {
    let rel = "tests/fixtures/annotation-injection.yml";
    for format in ["text", "json", "github"] {
        assert_eq!(
            run_in(root(), &["--format", format, rel]).status.code(),
            Some(0)
        );
        assert_eq!(
            run_in(root(), &["--format", format, "--fail-on", "high", rel])
                .status
                .code(),
            Some(1)
        );
        assert_eq!(
            run_in(root(), &["--format", format, "--fail-on", "medium", rel])
                .status
                .code(),
            Some(1)
        );
    }
    let text = stdout(&run_in(root(), &[rel]));
    assert!(text.starts_with("Scanned 1 workflow file(s); 4 finding(s)."));
    assert!(!text.contains("::warning file="));
}

#[test]
fn unusual_file_names_and_unreadable_files() {
    let dir = std::env::temp_dir().join(format!("wtc-github-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("wf")).unwrap();
    fs::write(
        dir.join("wf").join("odd, name %20.yml"),
        "on: push\njobs:\n  t:\n    steps:\n      - uses: acme/action@v1\n",
    )
    .unwrap();
    fs::write(dir.join("wf").join("broken.yml"), "on: push\njobs: [\n").unwrap();
    let output = run_in(&dir, &["--format", "github", "wf"]);
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(
        output.status.code(),
        Some(2),
        "unreadable files still exit 2"
    );
    let text = stdout(&output);
    assert_eq!(assert_well_formed(&text), 2, "{text}");
    assert!(
        text.contains(
            "::error file=wf/broken.yml,title=workflow-trust-check could not analyze this file::"
        ),
        "{text}"
    );
    assert!(
        text.contains("::warning file=wf/odd%2C name %2520.yml,line=5,"),
        "{text}"
    );
}

#[test]
fn help_lists_the_github_format() {
    let output = Command::new(env!("CARGO_BIN_EXE_workflow-trust-check"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("github"));
}
