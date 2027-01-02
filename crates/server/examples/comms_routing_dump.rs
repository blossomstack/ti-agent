//! Local-only, read-only dump of Comms routing data for offline router evals (#HorsieDev/267).
//!
//! Opens the Horsie database **read-only** (no migrations, `query_only`), and writes redacted,
//! labeled JSONL next to a README. It makes no network calls. It prints only counts and
//! distributions, never message bodies.
//!
//! ```text
//! cargo run -p horsie-server --example comms_routing_dump -- [--data-dir DIR] [--out DIR]
//! ```
//!
//! Defaults: `--data-dir` is the server's data dir (`HORSIE_DATA_DIR`, else `~/.horsie`);
//! `--out` is `~/horsie-research/comms-routing`.

use chrono::{DateTime, Utc};
use horsie_extensions::{CommsFeedItemRecord, SessionStore};
use horsie_server::comms_router::{
    COMMS_ROUTER_HISTORY_LIMIT, COMMS_ROUTER_SNIPPET_MAX_CHARS, CommsRouterTarget,
    CommsRoutingRequest, build_routing_prompt, build_routing_targets, feed_history_before,
    routing_history_entries,
};
use horsie_server::routes::comms::strip_comms_mentions;
use regex::{Captures, Regex};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------------------------

/// Redaction categories, in the order they are applied.
const CATEGORIES: [&str; 8] = [
    "secret_handle",
    "url",
    "email",
    "jwt",
    "prefixed_token",
    "long_hex",
    "long_base64",
    "phone",
];

type Counts = BTreeMap<&'static str, usize>;

struct Redactor {
    secret: Regex,
    url: Regex,
    email: Regex,
    jwt: Regex,
    prefixed: Regex,
    hex: Regex,
    base64: Regex,
    phone: Regex,
}

/// Host of a URL for the `[URL:<host>]` placeholder, or `None` when it doesn't look like a
/// plain hostname (so malformed userinfo such as `user:p/ss@host` never leaks as the "host").
fn url_host(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = host_port
        .split(':')
        .next()
        .unwrap_or_default()
        .trim_end_matches(['.', ',', ')', ']', ';', '!', '?'])
        .to_ascii_lowercase();
    let plain = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    (plain && (host.contains('.') || host == "localhost")).then_some(host)
}

impl Redactor {
    fn new() -> Self {
        let re = |p: &str| Regex::new(p).expect("valid redaction regex");
        Self {
            secret: re(r"\{\{\s*secret:[^}]*\}\}"),
            url: re(r#"(?i)\b(?:https?|wss?|ftp|ssh|git)://[^\s<>"'`]+"#),
            email: re(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b"),
            jwt: re(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
            prefixed: re(concat!(
                r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}",
                r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}",
                r"|github_pat_[A-Za-z0-9_]{20,}",
                r"|xox[abposr]-[A-Za-z0-9-]{10,}",
                r"|AKIA[0-9A-Z]{16}",
                r"|AIza[0-9A-Za-z_-]{30,})"
            )),
            hex: re(r"\b[0-9a-fA-F]{32,}\b"),
            base64: re(r"[A-Za-z0-9+/_-]{40,}={0,2}"),
            phone: re(concat!(
                r"\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4}\b",
                r"|\(\d{3}\)\s?\d{3}[\s.-]\d{4}\b",
                r"|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b",
                r"|\b1[3-9]\d{9}\b"
            )),
        }
    }

    /// Masks sensitive substrings in `text`, adding per-category hit counts to `counts`.
    fn redact(&self, text: &str, counts: &mut Counts) -> String {
        let mut out = text.to_string();
        let mut apply = |re: &Regex, category: &'static str, f: &dyn Fn(&Captures) -> Option<String>| {
            let mut hits = 0usize;
            let replaced = re
                .replace_all(&out, |caps: &Captures| match f(caps) {
                    Some(rep) => {
                        hits += 1;
                        rep
                    }
                    None => caps[0].to_string(),
                })
                .into_owned();
            if hits > 0 {
                *counts.entry(category).or_default() += hits;
            }
            out = replaced;
        };
        apply(&self.secret, "secret_handle", &|_| Some("[SECRET]".into()));
        apply(&self.url, "url", &|c| {
            Some(url_host(&c[0]).map_or_else(|| "[URL]".into(), |h| format!("[URL:{h}]")))
        });
        apply(&self.email, "email", &|_| Some("[EMAIL]".into()));
        apply(&self.jwt, "jwt", &|_| Some("[TOKEN]".into()));
        apply(&self.prefixed, "prefixed_token", &|_| Some("[TOKEN]".into()));
        apply(&self.hex, "long_hex", &|_| Some("[HEX]".into()));
        apply(&self.base64, "long_base64", &|c| {
            let s = &c[0];
            let mixed = s.chars().any(|ch| ch.is_ascii_digit())
                && s.chars().any(|ch| ch.is_ascii_uppercase())
                && s.chars().any(|ch| ch.is_ascii_lowercase());
            mixed.then(|| "[BASE64]".into())
        });
        apply(&self.phone, "phone", &|_| Some("[PHONE]".into()));
        out
    }
}

fn add_counts(into: &mut Counts, from: &Counts) {
    for (k, v) in from {
        *into.entry(k).or_default() += v;
    }
}

// ---------------------------------------------------------------------------------------------
// Dump model
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Direction {
    UserToSpace,
    SpaceToUser,
    SpaceToSpace,
}

impl Direction {
    /// Direction of a feed row; `None` for non-message markers (`compaction`). Kinds without a
    /// fixed mapping (`bot_to_user`, `question`, `page_published`, `approval`, …) are classified
    /// by sender type and whether a recipient space is recorded.
    fn of(item: &CommsFeedItemRecord) -> Option<Self> {
        match item.source_kind.as_str() {
            "compaction" => None,
            "user_to_maintainer" | "user_to_session" => Some(Self::UserToSpace),
            "maintainer_to_user" => Some(Self::SpaceToUser),
            "inter_space" => Some(Self::SpaceToSpace),
            _ if item.sender_type == "user" => Some(Self::UserToSpace),
            _ if item.recipient_space_id.is_some() => Some(Self::SpaceToSpace),
            _ => Some(Self::SpaceToUser),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::UserToSpace => "user_to_space",
            Self::SpaceToUser => "space_to_user",
            Self::SpaceToSpace => "space_to_space",
        }
    }
}

/// One feed row after redaction (computed once; every output file reuses it).
struct Prepared {
    item: CommsFeedItemRecord,
    /// Parsed `recipient_space_ids`; `Err` when the stored JSON is malformed.
    recipient_space_ids: Result<Option<Vec<String>>, ()>,
    direction: Option<Direction>,
    /// Redacted body, tags intact (what history snippets are built from).
    body: String,
    /// The row's `message`: for user→space rows the server's mention stripping is applied to the
    /// raw body and then redacted; other rows are never mention-stripped by the server, so it is
    /// the redacted body as-is.
    message: String,
    attachment_filenames: Vec<String>,
    /// Redaction hits in `message` + `attachment_filenames` (per-file counts).
    counts: Counts,
}

#[derive(Default)]
struct FileStats {
    rows: usize,
    redactions: Counts,
    targets: BTreeMap<String, usize>,
    multi: usize,
    skipped: BTreeMap<&'static str, usize>,
}

#[derive(Default)]
struct DirectionStats {
    rows: usize,
    thread_id: usize,
    kind: usize,
    hop_count: usize,
    routed_by: BTreeMap<String, usize>,
    source_kinds: BTreeMap<String, usize>,
}

struct Dump {
    dataset: Vec<Value>,
    auto_routed: Vec<Value>,
    all_messages: Vec<Value>,
    spaces: Vec<Value>,
    dataset_stats: FileStats,
    auto_stats: FileStats,
    all_stats: FileStats,
    direction_stats: BTreeMap<Direction, DirectionStats>,
    excluded_source_kinds: BTreeMap<String, usize>,
    feed_rows: usize,
    feed_redactions: Counts,
    space_redactions: Counts,
}

fn routed_by_label(item: &CommsFeedItemRecord, direction: Direction) -> Option<String> {
    if direction != Direction::UserToSpace || item.source_kind != "user_to_maintainer" {
        return None;
    }
    match item.routed_by.as_deref().map(|r| r.trim().to_ascii_lowercase()) {
        None => Some("explicit".into()),
        Some(r) if r.is_empty() => Some("explicit".into()),
        Some(r) => Some(r),
    }
}

/// Recorded target space ids of a user→space row: the grouped id list, else the single id.
fn recorded_target_ids(p: &Prepared) -> Vec<String> {
    match &p.recipient_space_ids {
        Ok(Some(ids)) if !ids.is_empty() => ids.clone(),
        _ => p.item.recipient_space_id.clone().into_iter().collect(),
    }
}

fn build_dump(store: &SessionStore) -> Result<Dump, String> {
    let redactor = Redactor::new();
    let spaces = store.list_spaces().map_err(|e| e.to_string())?;
    let space_names: HashMap<&str, &str> =
        spaces.iter().map(|s| (s.id.as_str(), s.name.as_str())).collect();

    // Spaces snapshot: exactly the router's target list, descriptions redacted.
    let mut space_redactions = Counts::new();
    let targets: Vec<CommsRouterTarget> = build_routing_targets(store, &spaces)
        .into_iter()
        .map(|mut t| {
            t.description = redactor.redact(&t.description, &mut space_redactions);
            t
        })
        .collect();
    let target_names: HashMap<&str, &str> =
        targets.iter().map(|t| (t.space_id.as_str(), t.name.as_str())).collect();
    let spaces_json: Vec<Value> = targets
        .iter()
        .map(|t| {
            json!({
                "space_id": t.space_id,
                "name": t.name,
                "tags": t.tags,
                "description": t.description,
            })
        })
        .collect();

    let rows = store
        .list_all_comms_feed_items_with_recipient_spaces()
        .map_err(|e| {
            format!("{e} (a DB from an older build? open it once with the current server)")
        })?;
    let feed_rows = rows.len();
    let mut feed_redactions = Counts::new();
    let prepared: Vec<Prepared> = rows
        .into_iter()
        .map(|(item, ids_json)| {
            let recipient_space_ids = match ids_json {
                None => Ok(None),
                Some(j) => serde_json::from_str::<Vec<String>>(&j).map(Some).map_err(|_| ()),
            };
            let direction = Direction::of(&item);
            // Feed-wide counts: each row's stored body once, plus its attachment names.
            let mut body_counts = Counts::new();
            let body = redactor.redact(&item.body, &mut body_counts);
            let mut counts = Counts::new();
            let message = if direction == Some(Direction::UserToSpace) {
                redactor.redact(&strip_comms_mentions(&item.body, &spaces), &mut counts)
            } else {
                counts = body_counts.clone();
                body.clone()
            };
            let mut name_counts = Counts::new();
            let attachment_filenames = item
                .attachments
                .iter()
                .map(|a| redactor.redact(&a.filename, &mut name_counts))
                .collect();
            add_counts(&mut counts, &name_counts);
            add_counts(&mut feed_redactions, &body_counts);
            add_counts(&mut feed_redactions, &name_counts);
            Prepared {
                item,
                recipient_space_ids,
                direction,
                body,
                message,
                attachment_filenames,
                counts,
            }
        })
        .collect();

    // History source: every feed row (compaction markers included, as in the live tail), in
    // `created_at ASC, id ASC` order, with redacted bodies.
    let history_items: Vec<CommsFeedItemRecord> = prepared
        .iter()
        .map(|p| CommsFeedItemRecord {
            body: p.body.clone(),
            ..p.item.clone()
        })
        .collect();

    let mut dump = Dump {
        dataset: Vec::new(),
        auto_routed: Vec::new(),
        all_messages: Vec::new(),
        spaces: spaces_json,
        dataset_stats: FileStats::default(),
        auto_stats: FileStats::default(),
        all_stats: FileStats::default(),
        direction_stats: BTreeMap::new(),
        excluded_source_kinds: BTreeMap::new(),
        feed_rows,
        feed_redactions,
        space_redactions,
    };

    for p in &prepared {
        let item = &p.item;
        let Some(direction) = p.direction else {
            *dump
                .excluded_source_kinds
                .entry(item.source_kind.clone())
                .or_default() += 1;
            continue;
        };
        let routed_by = routed_by_label(item, direction);
        let thread_id = item.thread_id.as_deref().filter(|t| !t.trim().is_empty());

        // ---- all_messages.jsonl (every direction, context + labels) ----
        let (sender, recipients): (String, Vec<String>) = match direction {
            Direction::UserToSpace => {
                let has_ids = matches!(&p.recipient_space_ids, Ok(Some(ids)) if !ids.is_empty());
                let names = if item.recipient_alias.trim().eq_ignore_ascii_case("@all") && !has_ids
                {
                    vec!["@all".to_string()]
                } else {
                    recorded_target_ids(p)
                        .iter()
                        .map(|id| match space_names.get(id.as_str()) {
                            Some(name) => name.to_string(),
                            None if Some(id) == item.recipient_space_id.as_ref() => item
                                .recipient_space_name
                                .clone()
                                .unwrap_or_else(|| id.clone()),
                            None => id.clone(),
                        })
                        .collect()
                };
                ("user".into(), names)
            }
            Direction::SpaceToUser => (
                item.sender_space_name
                    .clone()
                    .unwrap_or_else(|| item.sender_name.clone()),
                vec!["user".into()],
            ),
            Direction::SpaceToSpace => (
                item.sender_space_name
                    .clone()
                    .unwrap_or_else(|| item.sender_name.clone()),
                vec![item
                    .recipient_space_name
                    .clone()
                    .unwrap_or_else(|| item.recipient_alias.trim_start_matches('@').to_string())],
            ),
        };
        dump.all_messages.push(json!({
            "id": item.id,
            "created_at": item.created_at,
            "direction": direction.as_str(),
            "source_kind": item.source_kind,
            "sender": sender,
            "recipients": recipients,
            "routed_by": routed_by,
            "message": p.message,
            "attachment_filenames": p.attachment_filenames,
            "thread_id": thread_id,
            "reply_to": Value::Null,
            "kind": item.kind,
            "hop_count": item.hop_count,
        }));
        dump.all_stats.rows += 1;
        add_counts(&mut dump.all_stats.redactions, &p.counts);
        let ds = dump.direction_stats.entry(direction).or_default();
        ds.rows += 1;
        ds.thread_id += usize::from(thread_id.is_some());
        ds.kind += usize::from(item.kind.as_deref().is_some_and(|k| !k.trim().is_empty()));
        ds.hop_count += usize::from(item.hop_count.is_some());
        *ds.routed_by
            .entry(routed_by.clone().unwrap_or_else(|| "null".into()))
            .or_default() += 1;
        *ds.source_kinds.entry(item.source_kind.clone()).or_default() += 1;

        // ---- dataset.jsonl / auto_routed.jsonl (Comms sends to maintainers) ----
        let Some(routed_by) = routed_by else { continue };
        let (is_auto, stats) = match routed_by.as_str() {
            "explicit" => (false, &mut dump.dataset_stats),
            "auto" => (true, &mut dump.auto_stats),
            _ => {
                *dump.dataset_stats.skipped.entry("other_routed_by").or_default() += 1;
                continue;
            }
        };
        if item.subject.as_deref() == Some("Answer") {
            *stats.skipped.entry("question_answer_mirror").or_default() += 1;
            continue;
        }
        if p.message.trim().is_empty() {
            *stats.skipped.entry("empty_after_strip").or_default() += 1;
            continue;
        }
        if p.recipient_space_ids.is_err() {
            *stats.skipped.entry("malformed_recipient_space_ids").or_default() += 1;
            continue;
        }
        let is_all = item.recipient_alias.trim().eq_ignore_ascii_case("@all");
        if is_all && !matches!(&p.recipient_space_ids, Ok(Some(ids)) if !ids.is_empty()) {
            // An `@all` row without its grouped id list: the label would be incomplete.
            *stats.skipped.entry("all_without_recorded_targets").or_default() += 1;
            continue;
        }
        let ids = recorded_target_ids(p);
        if ids.is_empty() {
            *stats.skipped.entry("no_recorded_target").or_default() += 1;
            continue;
        }
        if ids.iter().any(|id| !space_names.contains_key(id.as_str())) {
            *stats.skipped.entry("target_space_deleted").or_default() += 1;
            continue;
        }
        let Some(names) = ids
            .iter()
            .map(|id| target_names.get(id.as_str()).map(|n| n.to_string()))
            .collect::<Option<Vec<String>>>()
        else {
            *stats.skipped.entry("target_not_routable").or_default() += 1;
            continue;
        };
        let multi = is_all || names.len() > 1;

        let now = DateTime::parse_from_rfc3339(&item.created_at)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        let window = feed_history_before(&history_items, &item.created_at, &item.id);
        let history = routing_history_entries(window.to_vec(), now);
        let request = CommsRoutingRequest {
            targets: targets.clone(),
            recent_messages: history.clone(),
            message: p.message.trim().to_string(),
            attachment_filenames: p.attachment_filenames.clone(),
        };
        let prompt = build_routing_prompt(&request);

        let mut row = json!({
            "id": item.id,
            "created_at": item.created_at,
            "message": request.message,
            "attachment_filenames": request.attachment_filenames,
            "multi": multi,
            "all": is_all,
            "thread_id": thread_id,
            "reply_to": Value::Null,
            "history": history.iter().map(|h| json!({
                "relative_age": h.relative_age,
                "sender": h.sender_name,
                "recipient": h.recipient_alias,
                "snippet": h.snippet,
            })).collect::<Vec<_>>(),
            "prompt": prompt,
        });
        row[if is_auto { "routed_targets" } else { "true_targets" }] = json!(names);

        stats.rows += 1;
        stats.multi += usize::from(multi);
        add_counts(&mut stats.redactions, &p.counts);
        for name in &names {
            *stats.targets.entry(name.clone()).or_default() += 1;
        }
        if is_auto {
            dump.auto_routed.push(row);
        } else {
            dump.dataset.push(row);
        }
    }
    Ok(dump)
}

// ---------------------------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------------------------

fn write_jsonl(path: &Path, rows: &[Value]) -> std::io::Result<()> {
    let mut out = String::new();
    for row in rows {
        out.push_str(&serde_json::to_string(row).expect("serialize row"));
        out.push('\n');
    }
    write_private(path, out.as_bytes())
}

/// Writes a fresh owner-only (0600 on Unix) file: any existing file or symlink at `path` is
/// removed first, and `create_new` refuses to follow one planted in between.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)] // owner-only permissions; Windows keeps the profile dir's ACLs
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(bytes)
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)] // owner-only permissions; Windows keeps the profile dir's ACLs
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        builder.mode(0o700);
        builder.create(dir)?;
        // Also tighten a pre-existing output dir.
        return std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[allow(unreachable_code)] // reached off Unix only
    builder.create(dir)
}

fn fmt_counts(counts: &Counts) -> String {
    let total: usize = counts.values().sum();
    let parts: Vec<String> = CATEGORIES
        .iter()
        .map(|c| format!("{c}={}", counts.get(c).copied().unwrap_or(0)))
        .collect();
    format!("total={total} ({})", parts.join(", "))
}

fn fmt_map<K: std::fmt::Display, V: std::fmt::Display>(map: &BTreeMap<K, V>) -> String {
    if map.is_empty() {
        return "none".into();
    }
    map.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn pct(n: usize, d: usize) -> String {
    if d == 0 {
        "n/a".into()
    } else {
        format!("{:.1}%", 100.0 * n as f64 / d as f64)
    }
}

fn summary(dump: &Dump) -> String {
    let mut s = String::new();
    s.push_str(&format!("feed rows read: {}\n", dump.feed_rows));
    s.push_str(&format!(
        "excluded (not messages): {}\n",
        fmt_map(&dump.excluded_source_kinds)
    ));
    for (label, st) in [
        ("dataset.jsonl", &dump.dataset_stats),
        ("auto_routed.jsonl", &dump.auto_stats),
    ] {
        s.push_str(&format!(
            "{label}: rows={} multi={} skipped: {}\n  targets: {}\n  redactions: {}\n",
            st.rows,
            st.multi,
            fmt_map(&st.skipped),
            fmt_map(&st.targets),
            fmt_counts(&st.redactions)
        ));
    }
    s.push_str(&format!(
        "all_messages.jsonl: rows={}\n  redactions: {}\n",
        dump.all_stats.rows,
        fmt_counts(&dump.all_stats.redactions)
    ));
    for (dir, st) in &dump.direction_stats {
        s.push_str(&format!(
            "  {}: rows={} thread_id={} ({}) kind={} ({}) hop_count={} ({}) reply_to=0 routed_by: {}\n    source_kind: {}\n",
            dir.as_str(),
            st.rows,
            st.thread_id,
            pct(st.thread_id, st.rows),
            st.kind,
            pct(st.kind, st.rows),
            st.hop_count,
            pct(st.hop_count, st.rows),
            fmt_map(&st.routed_by),
            fmt_map(&st.source_kinds)
        ));
    }
    s.push_str(&format!(
        "spaces.json: {} targets, description redactions: {}\n",
        dump.spaces.len(),
        fmt_counts(&dump.space_redactions)
    ));
    s.push_str(&format!(
        "redactions over all feed rows (each row once): {}\n",
        fmt_counts(&dump.feed_redactions)
    ));
    s
}

fn readme(dump: &Dump, generated_at: &str) -> String {
    let dir_table: String = dump
        .direction_stats
        .iter()
        .map(|(d, st)| {
            format!(
                "| `{}` | {} | {} ({}) | 0 (0%) | {} ({}) | {} ({}) |\n",
                d.as_str(),
                st.rows,
                st.thread_id,
                pct(st.thread_id, st.rows),
                st.kind,
                pct(st.kind, st.rows),
                st.hop_count,
                pct(st.hop_count, st.rows)
            )
        })
        .collect();
    format!(
        r#"# Comms routing dataset (#HorsieDev/267)

Generated {generated_at} by `crates/server/examples/comms_routing_dump.rs` (blossomstack/horsie,
branch `comms-routing-dump`) from the live Horsie DB, opened read-only. Local only: nothing was
uploaded. Every text field is redacted (see below).

## Files: labels vs context

| File | Role |
|---|---|
| `dataset.jsonl` | **Labels.** Routing ground truth: explicit user→space Comms sends (`@tag`, `@all`, or an explicit target; `routed_by IS NULL`). `true_targets` is the label. |
| `auto_routed.jsonl` | **Proxy labels only.** Past `routed_by='auto'` sends. `routed_targets` is what the current remote router chose with high confidence; the user did not pick it. Use it for precision-by-proxy, not as ground truth. |
| `all_messages.jsonl` | Mixed. `direction=user_to_space` with `routed_by=explicit` = the same ground truth as `dataset.jsonl`. `direction=space_to_user` = **per-space labeled text by sender** (the sender space is the label, e.g. for embedding kNN); prefer `source_kind` `maintainer_to_user` (bot replies) and `bot_to_user` (`message_user` tool), since `question`, `page_published`, `approval` and `root_autonomy_audit` bodies are server-formatted notices. Every other row (`space_to_space`, `routed_by=auto`, `routed_by=null` user rows) is **context only**. |
| `spaces.json` | Context: the router's current target list (`space_id`, `name`, `tags`, `description`), computed with `build_routing_targets` exactly as the live router does, descriptions redacted. |

## `dataset.jsonl` / `auto_routed.jsonl` schema

- `id`, `created_at`: the `comms_feed_items` row.
- `message`: the body with the server's own mention stripping (`strip_comms_mentions`, i.e.
  `parse_mentions` in `routes/comms.rs`: leading and trailing standalone `@Name`/`@all` removed,
  inline mentions kept) applied to the raw body, then redacted. Rows that end up empty are
  skipped.
- `attachment_filenames`: redacted.
- `true_targets` (dataset) / `routed_targets` (auto): current space names of the recorded
  recipients (`recipient_space_ids` for grouped sends, else `recipient_space_id`).
- `multi`: `true` for `@all` or more than one target. `all`: `true` for `@all`.
- `thread_id`, `reply_to`: see "Threads and replies". Always `null` on these rows today.
- `history`: the router's history window **as of this message**: the {limit} feed rows strictly
  before `(created_at, id)` in the live tail's order (`created_at, id`; compaction markers
  included, as in the live tail), oldest first, each `{{relative_age, sender, recipient,
  snippet}}` with the snippet ≤{snippet} chars and `relative_age` measured from this row's
  `created_at`.
- `prompt`: `build_routing_prompt` on {{spaces.json targets, history, message,
  attachment_filenames}}, i.e. the exact user prompt the router would get. The system prompt is
  `ROUTER_SYSTEM_PROMPT` in `crates/server/src/comms_router.rs`.

## `all_messages.jsonl` schema

`id`, `created_at`, `direction` (`user_to_space` | `space_to_user` | `space_to_space`),
`source_kind` (raw), `sender` (`user` or a space name), `recipients` (space names, `@all`, or
`["user"]`), `routed_by` (`explicit` | `auto` | null), `message` (redacted; user→space rows are
mention-stripped like `dataset.jsonl`, bot-sent rows are kept as sent since the server never
strips them),
`attachment_filenames`, `thread_id`, `reply_to`, `kind`, `hop_count`.

- `routed_by` is set only on `user_to_maintainer` rows: null in the DB → `explicit`, `auto` →
  `auto`. It is null on `user_to_session` rows (a message typed into a worker session, not a
  Comms send) and on all non-user rows.
- Recipient names come from the current spaces; deleted spaces fall back to the name recorded on
  the row, or the raw id.
- `direction` comes from `source_kind` (`user_to_maintainer`/`user_to_session` → user_to_space,
  `maintainer_to_user` → space_to_user, `inter_space` → space_to_space); any other kind is
  classified by sender (`user` → user_to_space) and by whether a recipient space is recorded
  (yes → space_to_space, no → space_to_user). The per-direction `source_kind` breakdown is in
  the summary below.
- Excluded as non-messages: {excluded}.

## Threads and replies (how each field is set)

- `thread_id`: copied from the DB, never inferred. Only inter-space messages get one: the
  `inter_space` tool uses the caller's `thread_id` when a bot replies in a thread, else the new
  message's own id (server-assigned; `crates/server/src/inter_space_tool.rs`). Every user→space
  and space→user writer stores `thread_id: None`. The Comms send API (`SendCommsMessageRequest`
  in `api/comms.fl`) has no thread or reply field at all.
- `reply_to`: there is no reply-to column on `comms_feed_items` or `inter_space_messages`, and no
  UI sends one, so it is always `null`.
- `kind`, `hop_count`: server-assigned on inter-space rows (`kind` is the bot-chosen message
  kind, e.g. `request`/`reply`/`info`; `hop_count` is the thread hop counter). `bot_to_user`
  rows store the `message_user` tool's severity in `kind`. Null elsewhere.

| direction | rows | thread_id | reply_to | kind | hop_count |
|---|---|---|---|---|---|
{dir_table}
## Row counts and skips

```
{summary}```

Skip reasons: `question_answer_mirror` = answers to bot questions mirrored into Comms (`subject =
"Answer"`; a formatted body, not a free-text send); `empty_after_strip` = attachment-only or
mention-only; `no_recorded_target` = no recipient recorded; `target_space_deleted` = a target space
no longer exists; `target_not_routable` = a target space exists but has no maintainer bot, so it
isn't in the router's target list; `other_routed_by` = an unknown `routed_by` value;
`malformed_recipient_space_ids` = unparsable grouped target list; `all_without_recorded_targets`
= an `@all` row with no grouped target list (the label would be incomplete).

## Redaction

Applied to every body, attachment filename, and space description before anything is written
(and before history snippets are truncated), in this order: `{{{{secret:…}}}}` handles →
`[SECRET]`; URLs → `[URL:<host>]` (host only); emails → `[EMAIL]`; JWTs and prefixed keys
(`sk-`, `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, `github_pat_`, `xox*-`, `AKIA…`, `AIza…`) →
`[TOKEN]`; hex runs ≥32 → `[HEX]`; base64-like runs ≥40 with mixed case and digits →
`[BASE64]`; phone numbers (international `+…`, `(xxx) xxx-xxxx`, `xxx-xxx-xxxx`, CN mobile) →
`[PHONE]`. Counts are in the summary above (per file, and over all feed rows, each counted once).
Redaction is heuristic: expect some false positives (e.g. 32+ char commit hashes, long mixed-case
paths) and possibly misses (unusual token formats).

## Caveats

- `spaces.json` and the target list inside every `prompt` are a **current** snapshot, not as of
  each message (`agent.md` and tags aren't versioned). Space names are current too; rows whose
  target space was deleted are dropped (count above).
- `prompt` is built from redacted text, so placeholders can shift where snippets are truncated
  compared with what the router saw live.
- For explicit rows the router never actually ran; `prompt` is what it would have received.
  Auto rows' `prompt` is a reconstruction (current targets, history as of the row).
- `user_to_maintainer` rows also include messages typed directly into a maintainer's own session
  (mirrored into Comms with the same shape), so not every `explicit` row came from the Comms
  composer.
- Grouped (`@all` / multi-target) rows record only the targets that were actually delivered, so a
  partial delivery failure shrinks `true_targets`.
- User→space bodies are already stored mention-stripped by the send handler; the dump re-applies
  the same stripping (a no-op for them) to catch legacy rows, and then redacts.
- `history` uses rows as stored now; rows deleted since (e.g. removed inter-space messages) are
  missing from it.
"#,
        limit = COMMS_ROUTER_HISTORY_LIMIT,
        snippet = COMMS_ROUTER_SNIPPET_MAX_CHARS,
        excluded = fmt_map(&dump.excluded_source_kinds),
        summary = summary(dump),
    )
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let data_dir = horsie_core::resolve_data_dir(arg_value(&args, "--data-dir").as_deref());
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let cwd = std::env::current_dir().ok();
    let out_raw = match arg_value(&args, "--out") {
        Some(raw) => raw,
        None => home
            .as_ref()
            .ok_or("no home dir; pass --out")?
            .join("horsie-research")
            .join("comms-routing")
            .to_string_lossy()
            .into_owned(),
    };
    let out_dir = horsie_core::expand_and_normalize_path(&out_raw, home.as_deref(), cwd.as_deref());
    if out_dir.starts_with(&data_dir) {
        return Err(format!(
            "refusing to write inside the data dir {}",
            data_dir.display()
        ));
    }

    let store = SessionStore::open_read_only(&data_dir).map_err(|e| e.to_string())?;
    let dump = build_dump(&store)?;
    drop(store);

    create_private_dir(&out_dir).map_err(|e| e.to_string())?;
    let io = |r: std::io::Result<()>| r.map_err(|e| e.to_string());
    io(write_jsonl(&out_dir.join("dataset.jsonl"), &dump.dataset))?;
    io(write_jsonl(&out_dir.join("auto_routed.jsonl"), &dump.auto_routed))?;
    io(write_jsonl(&out_dir.join("all_messages.jsonl"), &dump.all_messages))?;
    let spaces = serde_json::to_string_pretty(&dump.spaces).expect("serialize spaces");
    io(write_private(&out_dir.join("spaces.json"), spaces.as_bytes()))?;
    let generated_at = Utc::now().to_rfc3339();
    io(write_private(
        &out_dir.join("README.md"),
        readme(&dump, &generated_at).as_bytes(),
    ))?;

    // Counts and distributions only; never bodies.
    println!("wrote {}", out_dir.display());
    print!("{}", summary(&dump));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use horsie_core::ThinkingLevel;
    use horsie_extensions::CommsAttachmentRecord;
    use horsie_server::comms_router::build_routing_request;

    fn redact(text: &str) -> (String, Counts) {
        let mut counts = Counts::new();
        let out = Redactor::new().redact(text, &mut counts);
        (out, counts)
    }

    #[test]
    fn redaction_masks_each_category_and_counts_hits() {
        let cases: [(&str, &str, &str); 13] = [
            ("see https://alice:p/ss@internal.corp/x", "see [URL]", "url"),
            ("use {{secret:OPENAI_KEY}} here", "use [SECRET] here", "secret_handle"),
            (
                "see https://user:pw@Docs.Example.com:8443/a/b?q=1#x now",
                "see [URL:docs.example.com] now",
                "url",
            ),
            ("mail me at jane.doe+x@corp.example.org.", "mail me at [EMAIL].", "email"),
            (
                "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
                "jwt [TOKEN]",
                "jwt",
            ),
            ("key sk-ant-api03-abcdefghijklmnop1234", "key [TOKEN]", "prefixed_token"),
            ("gh ghp_0123456789abcdefghijABCDEFGHIJ", "gh [TOKEN]", "prefixed_token"),
            ("slack xoxb-1234567890-abcdefghij", "slack [TOKEN]", "prefixed_token"),
            ("aws AKIAIOSFODNN7EXAMPLE", "aws [TOKEN]", "prefixed_token"),
            (
                "sha 0123456789abcdef0123456789abcdef0123abcd",
                "sha [HEX]",
                "long_hex",
            ),
            (
                "blob QWxhZGRpbjpvcGVuIHNlc2FtZQ1234567890abcdEFGH==",
                "blob [BASE64]",
                "long_base64",
            ),
            ("call +1 415 555 0134 today", "call [PHONE] today", "phone"),
            ("call (415) 555-0134", "call [PHONE]", "phone"),
        ];
        for (input, expected, category) in cases {
            let (out, counts) = redact(input);
            assert_eq!(out, expected, "input category {category}");
            assert_eq!(counts.get(category), Some(&1), "{category}: {counts:?}");
            assert_eq!(counts.values().sum::<usize>(), 1, "{category}: {counts:?}");
        }
    }

    #[test]
    fn redaction_leaves_ordinary_text_alone() {
        for input in [
            "@Infra check deploy status for PR #230 at 10:30",
            "commit 8fe9ac8 and issue #HorsieDev/267",
            "dates 2027-01-02, ids 94a8bc38-b6e4-49a7-8dae-c1cf487ec671",
            "path crates/server/src/comms_router.rs line 1024",
            "task-runner and desk-lamp",
            "email foo@Infra without a TLD",
        ] {
            let (out, counts) = redact(input);
            assert_eq!(out, input);
            assert!(counts.is_empty(), "{input}: {counts:?}");
        }
    }

    fn open_fixture() -> (PathBuf, std::sync::Arc<SessionStore>) {
        let dir = std::env::temp_dir().join(format!("comms-dump-test-{}", horsie_core::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = SessionStore::open(&dir).unwrap();
        (dir, store)
    }

    fn feed_item(id: &str, created_at: DateTime<Utc>, space: (&str, &str), body: &str) -> CommsFeedItemRecord {
        CommsFeedItemRecord {
            id: id.into(),
            source_kind: "user_to_maintainer".into(),
            created_at: created_at.to_rfc3339(),
            sender_type: "user".into(),
            sender_name: "You".into(),
            sender_icon: None,
            sender_space_id: None,
            sender_space_name: None,
            recipient_alias: format!("@{}", space.1),
            recipient_space_id: Some(space.0.into()),
            recipient_space_name: Some(space.1.into()),
            recipient_session_id: None,
            recipient_session_title: None,
            subject: None,
            body: body.into(),
            kind: None,
            thread_id: None,
            hop_count: None,
            attachments: Vec::new(),
            routed_by: None,
        }
    }

    #[test]
    fn dump_rows_match_router_prompt_strip_tags_and_label_directions() {
        let (dir, store) = open_fixture();
        let infra = store.create_space("Infra").unwrap();
        let web = store.create_space("Web Team").unwrap();
        let gone = store.create_space("Gone").unwrap();
        for s in [&infra, &web, &gone] {
            store.ensure_space_bot(&s.id, ThinkingLevel::Off).unwrap();
        }
        store.set_space_tags(&infra.id, &["ops".into(), "deploy".into()]).unwrap();
        store
            .write_space_agent_md(&infra.id, "# Infra\n- Owns deployments and CI")
            .unwrap();

        let now = Utc::now();
        let mins = |m: i64| now - chrono::Duration::seconds(m * 60 + 30);
        let infra_ref = (infra.id.as_str(), "Infra");
        let web_ref = (web.id.as_str(), "Web Team");
        store
            .insert_comms_feed_item(&feed_item("a1", mins(30), infra_ref, "staging is down?"))
            .unwrap();
        let mut reply = feed_item("a2", mins(20), infra_ref, "Looking into it");
        reply.source_kind = "maintainer_to_user".into();
        reply.sender_type = "bot".into();
        reply.sender_name = "Infra".into();
        reply.sender_space_id = Some(infra.id.clone());
        reply.sender_space_name = Some("Infra".into());
        reply.recipient_alias = "You".into();
        store.insert_comms_feed_item(&reply).unwrap();
        let mut hop = feed_item("a3", mins(10), web_ref, "@Web Team can you check the CDN?");
        hop.source_kind = "inter_space".into();
        hop.sender_type = "bot".into();
        hop.sender_space_name = Some("Infra".into());
        hop.thread_id = Some("t-1".into());
        hop.kind = Some("request".into());
        hop.hop_count = Some(1);
        store.insert_comms_feed_item(&hop).unwrap();
        let mut answer = feed_item("a4", mins(9), infra_ref, "Q: ok?\nA: yes");
        answer.subject = Some("Answer".into());
        store.insert_comms_feed_item(&answer).unwrap();
        let mut auto = feed_item("a5", mins(8), web_ref, "button color is off");
        auto.routed_by = Some("auto".into());
        store.insert_comms_feed_item(&auto).unwrap();
        store
            .insert_comms_feed_item(&feed_item("a6", mins(7), (&gone.id, "Gone"), "hello gone"))
            .unwrap();
        let mut all = feed_item("a7", mins(6), infra_ref, "standup in 5");
        all.recipient_alias = "@all".into();
        let all_ids = vec![infra.id.clone(), web.id.clone()];
        store
            .insert_comms_feed_item_with_recipient_spaces(&all, Some(&all_ids))
            .unwrap();
        let mut compaction = feed_item("a8", mins(5), infra_ref, "12 older messages compacted");
        compaction.source_kind = "compaction".into();
        store.insert_comms_feed_item(&compaction).unwrap();

        store.delete_space(&gone.id).unwrap();

        // What the live router would send for the next message, right now. The stored body
        // keeps its mentions, as legacy/backfilled rows do, to exercise tag stripping.
        let spaces = store.list_spaces().unwrap();
        let mut attachment = feed_item("zz", now, infra_ref, "@Infra  is prod deployed? @Infra");
        attachment.attachments = vec![CommsAttachmentRecord {
            id: "att".into(),
            filename: "log.txt".into(),
            mime_type: "text/plain".into(),
            size_bytes: 3,
            url: String::new(),
            is_image: false,
        }];
        let expected = build_routing_prompt(&build_routing_request(
            &store,
            &spaces,
            "is prod deployed?",
            vec!["log.txt".into()],
        ));
        store.insert_comms_feed_item(&attachment).unwrap();

        // Read through the read-only store, as the tool does.
        let ro = SessionStore::open_read_only(&dir).unwrap();
        assert!(ro.insert_comms_feed_item(&feed_item("w", now, infra_ref, "x")).is_err());
        let dump = build_dump(&ro).unwrap();

        let row = dump.dataset.iter().find(|r| r["id"] == "zz").expect("zz row");
        assert_eq!(row["message"], "is prod deployed?");
        assert_eq!(row["true_targets"], json!(["Infra"]));
        assert_eq!(row["multi"], false);
        assert_eq!(row["history"].as_array().unwrap().len(), 8);
        assert_eq!(row["prompt"].as_str().unwrap(), expected);

        let all_row = dump.dataset.iter().find(|r| r["id"] == "a7").expect("@all row");
        assert_eq!(all_row["true_targets"], json!(["Infra", "Web Team"]));
        assert_eq!(all_row["multi"], true);
        assert_eq!(all_row["all"], true);

        let ids = |rows: &[Value]| rows.iter().map(|r| r["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(ids(&dump.dataset), vec!["a1", "a7", "zz"]);
        assert_eq!(ids(&dump.auto_routed), vec!["a5"]);
        assert_eq!(dump.auto_routed[0]["routed_targets"], json!(["Web Team"]));
        assert_eq!(dump.dataset_stats.skipped.get("question_answer_mirror"), Some(&1));
        assert_eq!(dump.dataset_stats.skipped.get("target_space_deleted"), Some(&1));

        // all_messages: every message row, compaction excluded.
        assert_eq!(dump.all_messages.len(), 8);
        assert_eq!(dump.excluded_source_kinds.get("compaction"), Some(&1));
        let by_id = |id: &str| dump.all_messages.iter().find(|r| r["id"] == id).unwrap().clone();
        assert_eq!(by_id("a2")["direction"], "space_to_user");
        assert_eq!(by_id("a2")["sender"], "Infra");
        assert_eq!(by_id("a2")["routed_by"], Value::Null);
        assert_eq!(by_id("a3")["direction"], "space_to_space");
        assert_eq!(by_id("a3")["recipients"], json!(["Web Team"]));
        assert_eq!(by_id("a3")["thread_id"], "t-1");
        // Bot bodies are never mention-stripped by the server, so they stay intact.
        assert_eq!(by_id("a3")["message"], "@Web Team can you check the CDN?");
        assert_eq!(by_id("a3")["hop_count"], 1);
        assert_eq!(by_id("a5")["routed_by"], "auto");
        assert_eq!(by_id("a6")["recipients"], json!(["Gone"]));
        assert_eq!(by_id("zz")["routed_by"], "explicit");
        assert_eq!(by_id("zz")["message"], "is prod deployed?");
        assert_eq!(by_id("zz")["attachment_filenames"], json!(["log.txt"]));
        assert_eq!(by_id("zz")["thread_id"], Value::Null);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
