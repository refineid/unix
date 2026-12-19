// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Tests of the Unix edge: the cache directory resolution and, by
//! hand, the live lists over this crate's HTTP stack. Fetching,
//! storing and refreshing are core's to test.

use super::*;
use crate::test_util::{TempDir, TestResult, check, check_true};
use refineid_doc_sign::uri::Uri;
use refineid_doc_sign::verification::trusted_list::{
    LOTL_LOCATION, MAX_LIST_BYTES, TrustedLists, fetch_over_http, lotl_signers,
};

#[test]
fn the_cache_resolves_explicit_override_and_platform_defaults() -> TestResult {
    let resolved = |environment: &'static [(&'static str, &'static str)]| {
        directory_from(|name| {
            environment
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        })
    };
    check(
        &resolved(&[
            (TRUSTED_LISTS_DIR_ENV, "/synthetic/explicit"),
            (XDG_CACHE_HOME, "/synthetic/cache"),
            (HOME, "/synthetic/home"),
        ]),
        &Some(PathBuf::from("/synthetic/explicit")),
        "explicit override",
    )?;
    #[cfg(target_os = "macos")]
    {
        check(
            &resolved(&[
                (XDG_CACHE_HOME, "/synthetic/cache"),
                (HOME, "/synthetic/home"),
            ]),
            &Some(PathBuf::from(
                "/synthetic/home/Library/Caches/fi.refineid/trusted-lists",
            )),
            "macOS Library/Caches",
        )?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        check(
            &resolved(&[
                (XDG_CACHE_HOME, "/synthetic/cache"),
                (HOME, "/synthetic/home"),
            ]),
            &Some(PathBuf::from("/synthetic/cache/refineid/trusted-lists")),
            "XDG",
        )?;
        check(
            &resolved(&[(XDG_CACHE_HOME, "relative"), (HOME, "/synthetic/home")]),
            &Some(PathBuf::from(
                "/synthetic/home/.cache/refineid/trusted-lists",
            )),
            "HOME",
        )?;
    }
    check(&resolved(&[]), &None, "none")
}

#[test]
fn privileged_process_gets_no_user_cache() -> TestResult {
    let env = |name: &str| match name {
        XDG_CACHE_HOME => Some(OsString::from("/synthetic/cache")),
        HOME => Some(OsString::from("/synthetic/home")),
        _ => None,
    };
    check(
        &user_cache_for(true, env),
        &None,
        "privileged process refuses per-user cache",
    )?;
    #[cfg(target_os = "macos")]
    let expected = PathBuf::from("/synthetic/home/Library/Caches/fi.refineid/trusted-lists");
    #[cfg(not(target_os = "macos"))]
    let expected = PathBuf::from("/synthetic/cache/refineid/trusted-lists");
    check(
        &user_cache_for(false, env),
        &Some(ListCache::at(expected)),
        "unprivileged process resolves per-user cache",
    )
}

/// The live lists, over the network, into a scratch cache. Run by hand:
/// `cargo test -p refineid-client live_lists -- --ignored --nocapture`.
#[test]
#[ignore = "fetches the live EU trusted lists over the network"]
fn live_lists_fetch_read_and_anchor() -> TestResult {
    crate::doc_sign_http::install();
    let now = refineid_doc_sign::now_date_time();
    let lotl = Uri::parse(LOTL_LOCATION.to_owned())?;
    let bytes = refineid_doc_sign::http::get(&lotl, MAX_LIST_BYTES)
        .map_err(|error| format!("list of the lists: {error}"))?;
    println!("list of the lists: {} bytes", bytes.len());
    let dir = TempDir::new("trusted-lists-live")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    let run = run_anchors_with_prefetch(
        Some(&cache),
        now,
        Refresh::Now,
        &lotl_signers(),
        &fetch_over_http,
        &|_, _| {},
        &mut |_| {},
    );
    println!("{}", run.source);
    println!("{} anchors", run.anchors.anchors().len());
    let records = cache.load();
    let lists = TrustedLists::from_cache(&records, &lotl_signers())?;
    for list in lists.national() {
        match list.outcome() {
            Ok(read) => println!(
                "{} read: {} services, next update {:?}",
                list.territory(),
                read.services().len(),
                read.next_update()
            ),
            Err(failure) => {
                let why = list
                    .location()
                    .map(|location| refineid_doc_sign::http::get(location, MAX_LIST_BYTES))
                    .and_then(Result::err)
                    .map_or_else(String::new, |error| format!(" ({error})"));
                println!("{} not read: {failure}{why}", list.territory());
            }
        }
    }
    check_true(
        lists
            .national()
            .iter()
            .any(|list| list.territory() == FINNISH_TERRITORY && list.outcome().is_ok()),
        "the Finnish list read",
    )?;
    check_true(
        matches!(run.source, AnchorSource::Lists { .. }),
        "anchors come from the lists",
    )
}
