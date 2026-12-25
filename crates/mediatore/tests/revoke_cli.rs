// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! `mediatore revoke`'s old flag form (ADR-0099 decision 4): the hidden aliases of v0.6.0 are
//! gone since v0.6.4. Each old flag is refused by the parser, as a usage error (exit code 2)
//! naming the argument, before any kubeconfig is read; the subcommands parse and reach the
//! client. No cluster is reachable here, so a subcommand ends in an error after parsing.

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
fn each_old_flag_is_a_usage_error() {
    for (argv, flag) in [
        (&["--claim", "team-a/sb-1"][..], "--claim"),
        (&["--claim", "sb-1", "--ban-node"], "--claim"),
        (&["--ban-node"], "--ban-node"),
        (
            &[
                "--subject",
                "octocat",
                "--issuer",
                "https://issuer.example.com",
            ],
            "--subject",
        ),
        (&["--issuer", "https://issuer.example.com"], "--issuer"),
    ] {
        let out = revoke(argv);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert_eq!(out.status.code(), Some(2), "{argv:?}: {stderr}");
        assert!(
            stderr.contains("unexpected argument") && stderr.contains(flag),
            "{argv:?}: {stderr}"
        );
        assert!(!stderr.contains("kubeconfig"), "{argv:?}: {stderr}");
        assert!(stdout.is_empty(), "{argv:?}: {stdout}");
    }
}

#[test]
fn the_subcommands_parse_and_reach_the_client() {
    for argv in [
        &["claim", "team-a/sb-1"][..],
        &["subject", "https://issuer.example.com", "octocat"],
        &["blocks"],
    ] {
        let out = revoke(argv);
        let stderr = text(&out.stderr);
        assert!(
            !stderr.contains("unexpected argument"),
            "{argv:?}: {stderr}"
        );
        assert!(!stderr.contains("deprecated"), "{argv:?}: {stderr}");
        assert!(
            !out.status.success() && out.status.code() != Some(2),
            "no cluster, so the cut fails after parsing: {argv:?}: {stderr}"
        );
    }
}
