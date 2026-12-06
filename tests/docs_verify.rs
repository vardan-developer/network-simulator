//! Compile-tested verification suite for `examples/*.toml`, `docs/*.md`, `README.md`,
//! `ARCHITECTURE.md`, and `book.toml`.
//!
//! Guarantees that documentation stays a single verified source of truth:
//! - Every example topology parses cleanly.
//! - The `--no-cgroup` quickstart topology (`examples/wan_two_node.toml`) has no cgroup limits.
//! - Every fenced TOML block in `docs/*.md` and `README.md` is valid TOML, and complete topology
//!   and scenario blocks parse through `netsim`'s actual parsers.
//! - Every documented `netsim_*` Prometheus metric name exists in `src/metrics.rs`.
//! - Every `ServiceState` string matches the real enum serialization.
//! - Every relative Markdown link resolves to a real file, and every `docs/*.md` chapter is
//!   registered in `docs/SUMMARY.md`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use ferro_netsim::scenario::parse_scenario_str;
use ferro_netsim::service::ServiceState;
use ferro_netsim::topo::Topology;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn collect_md_files() -> Vec<PathBuf> {
    let root = repo_root();
    let mut files = vec![
        root.join("README.md"),
        root.join("ARCHITECTURE.md"),
        root.join("BENCHMARKS.md"),
    ];
    let docs_dir = root.join("docs");
    let mut doc_entries: Vec<PathBuf> = fs::read_dir(&docs_dir)
        .expect("read docs/")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("md"))
        .collect();
    doc_entries.sort();
    files.extend(doc_entries);
    files
}

#[test]
fn all_example_topologies_parse_and_quickstart_is_no_cgroup_safe() {
    let ex_dir = repo_root().join("examples");
    let mut tomls: Vec<PathBuf> = fs::read_dir(&ex_dir)
        .expect("read examples/")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    tomls.sort();
    assert!(!tomls.is_empty(), "expected at least one example topology");

    let mut checked_wan = false;
    for path in tomls {
        let topo = Topology::from_file(&path)
            .unwrap_or_else(|e| panic!("example {} failed to parse: {e}", path.display()));
        assert!(
            !topo.machines.is_empty(),
            "example {} has zero machines",
            path.display()
        );
        if path.file_name().and_then(|s| s.to_str()) == Some("wan_two_node.toml") {
            checked_wan = true;
            for m in &topo.machines {
                assert!(
                    m.cpu_max.is_none() && m.memory_max.is_none() && m.pids_max.is_none(),
                    "examples/wan_two_node.toml machine '{}' has cgroup limits, breaking --no-cgroup quickstart",
                    m.name
                );
            }
        }
    }
    assert!(checked_wan, "examples/wan_two_node.toml must exist");
}

#[test]
fn all_documented_toml_blocks_parse_cleanly() {
    let mut full_topos = 0usize;
    let mut scenarios = 0usize;
    let mut fragments = 0usize;

    for md_path in collect_md_files() {
        let content = fs::read_to_string(&md_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", md_path.display()));
        let mut in_block = false;
        let mut lang = String::new();
        let mut block_start = 0usize;
        let mut buf = String::new();

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if !in_block {
                if let Some(rest) = trimmed.strip_prefix("```") {
                    let tag = rest.trim();
                    if tag == "toml" || tag.starts_with("toml,") || tag.starts_with("toml ") {
                        in_block = true;
                        lang = tag.to_string();
                        block_start = idx + 1;
                        buf.clear();
                    }
                }
            } else if trimmed.starts_with("```") {
                in_block = false;
                let label = format!("{}:{}", md_path.display(), block_start);
                if lang.contains("ignore") {
                    continue;
                }
                // Always verify valid TOML syntax first.
                let _: toml::Value = toml::from_str(&buf)
                    .unwrap_or_else(|e| panic!("invalid TOML syntax at {label}: {e}\n---\n{buf}"));

                if lang.contains("fragment") {
                    fragments += 1;
                } else if lang.contains("scenario") || buf.contains("[[event]]") {
                    parse_scenario_str(&label, &buf)
                        .unwrap_or_else(|e| panic!("invalid scenario TOML at {label}: {e}\n---\n{buf}"));
                    scenarios += 1;
                } else if buf.contains("[[node]]") || buf.contains("[[spine_leaf]]") {
                    Topology::parse_str(&label, &buf)
                        .unwrap_or_else(|e| panic!("invalid topology TOML at {label}: {e}\n---\n{buf}"));
                    full_topos += 1;
                } else {
                    fragments += 1;
                }
            } else {
                buf.push_str(line);
                buf.push('\n');
            }
        }
        assert!(
            !in_block,
            "unclosed fenced code block starting at {}:{}",
            md_path.display(),
            block_start
        );
    }

    assert!(full_topos >= 3, "expected at least 3 compile-tested full topology TOML blocks in docs, got {full_topos}");
    assert!(scenarios >= 1, "expected at least 1 compile-tested scenario TOML block in docs, got {scenarios}");
    assert!(fragments >= 1, "expected TOML fragments to be syntax-checked");
}

#[test]
fn documented_prometheus_metrics_exist_in_metrics_rs() {
    let metrics_src = fs::read_to_string(repo_root().join("src/metrics.rs"))
        .expect("read src/metrics.rs");
    let mut defined_metrics = BTreeSet::new();
    for part in metrics_src.split('"') {
        if part.starts_with("netsim_")
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            defined_metrics.insert(part.to_string());
        }
    }
    assert!(
        defined_metrics.contains("netsim_up") && defined_metrics.contains("netsim_mount_ops_total"),
        "failed to extract metric families from src/metrics.rs"
    );

    let mut checked = 0usize;
    for md_path in collect_md_files() {
        let content = fs::read_to_string(&md_path).unwrap();
        let mut chars = content.split('`').enumerate();
        while let Some((i, seg)) = chars.next() {
            if i % 2 == 1 {
                // Inside inline backticks: extract any `netsim_*` metric identifier (before `{` or whitespace).
                let tok = seg.split(|c: char| c == '{' || c.is_whitespace()).next().unwrap_or("");
                if tok.starts_with("netsim_")
                    && !tok.ends_with('_')
                    && tok
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    assert!(
                        defined_metrics.contains(tok),
                        "documented metric `{tok}` in {} does not exist in src/metrics.rs",
                        md_path.display()
                    );
                    checked += 1;
                }
            }
        }
    }
    assert!(checked >= 10, "expected to verify >= 10 documented Prometheus metrics, checked {checked}");
}

#[test]
fn documented_service_states_match_runtime_enum() {
    let all_states = [
        ServiceState::Starting,
        ServiceState::Running,
        ServiceState::Unready,
        ServiceState::Ready,
        ServiceState::Restarting,
        ServiceState::Exited,
        ServiceState::Failed,
    ];
    let doc = fs::read_to_string(repo_root().join("docs/services-and-observability.md"))
        .expect("read docs/services-and-observability.md");
    for st in all_states {
        let name = st.as_str();
        assert!(
            doc.contains(&format!("`{name}`")),
            "docs/services-and-observability.md must document serialized ServiceState `{name}`"
        );
    }
    assert!(
        !doc.contains("`backing_off`") && !doc.contains("`stopped`"),
        "docs/services-and-observability.md contains obsolete non-existent service state names"
    );
}

#[test]
fn all_markdown_relative_links_resolve_and_mdbook_summary_is_complete() {
    let root = repo_root();
    let book_toml = fs::read_to_string(root.join("book.toml")).expect("book.toml must exist");
    assert!(
        book_toml.contains("src = \"docs\""),
        "book.toml must use docs/ as single source of truth (src = \"docs\")"
    );

    let summary_path = root.join("docs/SUMMARY.md");
    let summary = fs::read_to_string(&summary_path).expect("docs/SUMMARY.md must exist");

    // Verify every docs/*.md (except SUMMARY.md) is referenced in docs/SUMMARY.md.
    for entry in fs::read_dir(root.join("docs")).expect("read docs/") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("md") {
            let fname = path.file_name().unwrap().to_str().unwrap();
            if fname != "SUMMARY.md" {
                assert!(
                    summary.contains(fname),
                    "stray doc docs/{fname} is not linked in docs/SUMMARY.md"
                );
            }
        }
    }

    // Verify every relative link in all Markdown files points to a real file.
    for md_path in collect_md_files() {
        let content = fs::read_to_string(&md_path).unwrap();
        let parent = md_path.parent().unwrap_or(Path::new("."));
        let mut in_fence = false;
        for (lineno, line) in content.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            let bytes = line.as_bytes();
            let mut i = 0;
            while i + 1 < bytes.len() {
                if bytes[i] == b']' && bytes[i + 1] == b'(' {
                    if let Some(end_rel) = line[i + 2..].find(')') {
                        let raw_target = line[i + 2..i + 2 + end_rel].trim();
                        let target = raw_target.split('#').next().unwrap_or("").trim();
                        if !target.is_empty()
                            && !target.starts_with("http://")
                            && !target.starts_with("https://")
                            && !target.starts_with("mailto:")
                        {
                            let resolved = parent.join(target);
                            assert!(
                                resolved.exists(),
                                "broken link '{raw_target}' at {}:{} (resolved to {})",
                                md_path.display(),
                                lineno + 1,
                                resolved.display()
                            );
                        }
                        i = i + 2 + end_rel + 1;
                        continue;
                    }
                }
                i += 1;
            }
        }
    }
}
