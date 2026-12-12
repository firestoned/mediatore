// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! `mediatore revoke`'s old flag form (ADR-0099 decision 4): each hidden alias prints its
//! deprecation line on stderr, never on stdout, before it reaches the Kubernetes API, and the
//! subcommands print none. No cluster is reachable here, so every run ends in an error after
//! the line.

use std::process::{Command, Output};

fn revoke(args: &[&str]) -> Output {
    let home = std::env::temp_dir().join(format!("mediatore-revoke-cli-{}", std::process::id()));
    std::fs::create_dir_all(&home).expect("a scratch home");
    Command::new(env!("CARGO_BIN_EXE_mediatore"))
        .arg("revoke")
        .args(args)
        .env_clear()
        .env("HOME", &home)
        .env("KUBECONFIG", home.join("no-such-kubeconfig"))
        .output()
        .expect("the binary runs")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn the_old_claim_flag_prints_its_deprecation_line_on_stderr() {
    for argv in [
        &["--claim", "team-a/sb-1"][..],
        &["--claim", "sb-1", "--ban-node"],
    ] {
        let out = revoke(argv);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert!(
            stderr.contains("warning: `mediatore revoke --claim` is deprecated"),
            "{argv:?}: {stderr}"
        );
        assert!(
            stderr.contains("mediatore revoke claim <namespace>/<name>"),
            "{stderr}"
        );
        assert!(!stdout.contains("deprecated"), "{argv:?}: {stdout}");
        assert!(
            !out.status.success(),
            "no cluster, so the cut fails: {argv:?}"
        );
    }
}

#[test]
fn the_old_subject_flag_prints_its_deprecation_line_on_stderr() {
    let out = revoke(&[
        "--subject",
        "octocat",
        "--issuer",
        "https://issuer.example.com",
    ]);
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(
        stderr.contains("warning: `mediatore revoke --subject` is deprecated"),
        "{stderr}"
    );
    assert!(
        stderr.contains("mediatore revoke subject <issuer> <id>"),
        "{stderr}"
    );
    assert!(!stdout.contains("deprecated"), "{stdout}");
    assert!(!out.status.success());
}

#[test]
fn the_subcommands_print_no_deprecation_line() {
    for argv in [
        &["claim", "team-a/sb-1"][..],
        &["subject", "https://issuer.example.com", "octocat"],
        &["blocks"],
    ] {
        let out = revoke(argv);
        assert!(!text(&out.stderr).contains("deprecated"), "{argv:?}");
        assert!(!text(&out.stdout).contains("deprecated"), "{argv:?}");
        assert!(
            !out.status.success(),
            "no cluster, so the cut fails: {argv:?}"
        );
    }
}
