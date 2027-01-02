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
const CATEGORIES: [&str; 12] = [
    "secret_handle",
    "url",
    "email",
    "url_bare",
    "jwt",
    "prefixed_token",
    "credential",
    "long_hex",
    "long_base64",
    "opaque_key",
    "phone",
    "long_number",
];

type Counts = BTreeMap<&'static str, usize>;

struct Redactor {
    secret: Regex,
    url: Regex,
    email: Regex,
    url_bare: Regex,
    jwt: Regex,
    prefixed: Regex,
    bearer: Regex,
    assignment: Regex,
    hex: Regex,
    opaque: Regex,
    base64: Regex,
    phone: Regex,
    long_number: Regex,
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
            // Scheme-less URLs: `www.host[/…]` or `host.tld/…`. Group 1 is the preceding char (so
            // a `[URL:host]` placeholder or a path segment is never re-matched); group 2 the URL.
            url_bare: re(concat!(
                r#"(?i)(^|[^\w:/.@\[-])("#,
                r#"www\.[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?:[/?#][^\s<>"'`]*)?"#,
                r#"|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}[/?#][^\s<>"'`]*)"#
            )),
            jwt: re(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
            prefixed: re(concat!(
                r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}",
                r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}",
                r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}",
                r"|github_pat_[A-Za-z0-9_]{20,}",
                r"|glpat-[A-Za-z0-9_-]{16,}",
                r"|hf_[A-Za-z0-9]{20,}",
                r"|xox[abposr]-[A-Za-z0-9-]{10,}",
                r"|AKIA[0-9A-Z]{16}",
                r"|AIza[0-9A-Za-z_-]{30,})"
            )),
            // `Bearer <value>`: group 1 keeps the keyword and spacing.
            bearer: re(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
            // `password=…`, `api_key: …`, `"token": "…"`, `GITHUB_TOKEN=…` (no leading `\b`, so
            // env-style prefixes match too): group 1 keeps the key and separator. Values
            // starting with `[` are already placeholders.
            assignment: re(concat!(
                r#"(?i)((?:api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret"#,
                r#"|(?:auth|access|refresh|api)[_-]?token|token|secret|password|passwd|pwd)"#,
                r#""?\s*[:=]\s*"?)[^\s"',;\[\]{}]{4,}"#
            )),
            hex: re(r"\b[0-9a-fA-F]{32,}\b"),
            opaque: re(r"\b[A-Za-z0-9_-]{24,}"),
            base64: re(r"[A-Za-z0-9+/_-]{40,}={0,2}"),
            phone: re(concat!(
                r"\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4}\b",
                r"|\b00\d{1,3}[\s.-]?\d{1,4}(?:[\s.-]?\d{2,4}){2,4}\b",
                r"|\(\d{3}\)\s?\d{3}[\s.-]\d{4}\b",
                r"|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b",
                r"|\b0\d{2,3}-\d{7,8}\b",
                r"|\b1[3-9]\d{9}\b"
            )),
            // Any 10+ digit run, even inside a word (`v1735833600`, `id_4155550134`).
            long_number: re(r"\d{10,}"),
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
        apply(&self.url_bare, "url_bare", &|c| {
            let rep = url_host(&c[2]).map_or_else(|| "[URL]".into(), |h| format!("[URL:{h}]"));
            Some(format!("{}{rep}", &c[1]))
        });
        apply(&self.jwt, "jwt", &|_| Some("[TOKEN]".into()));
        apply(&self.prefixed, "prefixed_token", &|_| Some("[TOKEN]".into()));
        apply(&self.bearer, "credential", &|c| Some(format!("{}[REDACTED]", &c[1])));
        apply(&self.assignment, "credential", &|c| Some(format!("{}[REDACTED]", &c[1])));
        apply(&self.hex, "long_hex", &|_| Some("[HEX]".into()));
        apply(&self.base64, "long_base64", &|c| {
            let s = &c[0];
            let mixed = s.chars().any(|ch| ch.is_ascii_digit())
                && s.chars().any(|ch| ch.is_ascii_uppercase())
                && s.chars().any(|ch| ch.is_ascii_lowercase());
            mixed.then(|| "[BASE64]".into())
        });
        // Opaque keys: 24+ chars mixing letters with 2+ digits (UUIDs included on purpose;
        // snake_case identifiers with at most one digit are kept).
        apply(&self.opaque, "opaque_key", &|c| {
            let s = &c[0];
            let digits = s.chars().filter(char::is_ascii_digit).count();
            let letters = s.chars().filter(char::is_ascii_alphabetic).count();
            (digits >= 2 && letters >= 1).then(|| "[KEY]".into())
        });
        apply(&self.phone, "phone", &|_| Some("[PHONE]".into()));
        apply(&self.long_number, "long_number", &|_| Some("[NUMBER]".into()));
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
    /// Redacted `sender_name` / `recipient_alias` (the alias can hold a session title).
    sender_name: String,
    recipient_alias: String,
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
            // Attachment names, sender and recipient alias: counted per row and feed-wide.
            let mut name_counts = Counts::new();
            let attachment_filenames = item
                .attachments
                .iter()
                .map(|a| redactor.redact(&a.filename, &mut name_counts))
                .collect();
            let sender_name = redactor.redact(&item.sender_name, &mut name_counts);
            let recipient_alias = redactor.redact(&item.recipient_alias, &mut name_counts);
            add_counts(&mut counts, &name_counts);
            add_counts(&mut feed_redactions, &body_counts);
            add_counts(&mut feed_redactions, &name_counts);
            Prepared {
                item,
                recipient_space_ids,
                direction,
                body,
                sender_name,
                recipient_alias,
                message,
                attachment_filenames,
                counts,
            }
        })
        .collect();

    // History source: every feed row (compaction markers included, as in the live tail), in
    // `created_at ASC, id ASC` order, with redacted body, sender and recipient alias.
    let history_items: Vec<CommsFeedItemRecord> = prepared
        .iter()
        .map(|p| CommsFeedItemRecord {
            body: p.body.clone(),
            sender_name: p.sender_name.clone(),
            recipient_alias: p.recipient_alias.clone(),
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
        // Space names are redacted too (counted here); the sender / alias fallbacks already are.
        let mut name_counts = Counts::new();
        let mut name = |s: &str| redactor.redact(s, &mut name_counts);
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
                            Some(space) => name(space),
                            None if Some(id) == item.recipient_space_id.as_ref() => item
                                .recipient_space_name
                                .as_deref()
                                .map_or_else(|| id.clone(), &mut name),
                            None => id.clone(),
                        })
                        .collect()
                };
                ("user".into(), names)
            }
            Direction::SpaceToUser => (
                item.sender_space_name
                    .as_deref()
                    .map_or_else(|| p.sender_name.clone(), &mut name),
                vec!["user".into()],
            ),
            Direction::SpaceToSpace => {
                let sender = item
                    .sender_space_name
                    .as_deref()
                    .map_or_else(|| p.sender_name.clone(), &mut name);
                let recipient = item.recipient_space_name.as_deref().map_or_else(
                    || p.recipient_alias.trim_start_matches('@').to_string(),
                    &mut name,
                );
                (sender, vec![recipient])
            }
        };
        add_counts(&mut dump.all_stats.redactions, &name_counts);
        add_counts(&mut dump.feed_redactions, &name_counts);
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

Applied to every body, sender name, recipient alias (which can hold a worker session's title),
attachment filename, space name, and space description before anything is written (and before
history snippets are truncated), so `history`, `prompt` and `all_messages` sender/recipients are
covered. Order and placeholders (categories as in the counts):
1. `secret_handle`: `{{{{secret:…}}}}` handles → `[SECRET]`.
2. `url`: `scheme://…` → `[URL:<host>]`, host only (`[URL]` when the host looks malformed).
3. `email` → `[EMAIL]`.
4. `url_bare`: scheme-less `www.host[/…]` and `host.tld/…` → `[URL:<host>]`.
5. `jwt` and `prefixed_token` (`sk-…`, `sk_/rk_/pk_live|test_…`, `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`,
   `github_pat_`, `glpat-`, `hf_`, `xox*-`, `AKIA…`, `AIza…`) → `[TOKEN]`.
6. `credential`: the value after `Bearer`, or after `password`/`passwd`/`pwd`/`token`/`secret`/
   `api_key`/`access_key`/`client_secret`/`*_token` followed by `:` or `=` → `[REDACTED]`.
7. `long_hex`: hex runs ≥32 → `[HEX]`.
8. `long_base64`: runs ≥40 with upper, lower and digits → `[BASE64]`.
9. `opaque_key`: runs ≥24 of `[A-Za-z0-9_-]` with a letter and ≥2 digits (UUIDs included) →
   `[KEY]`.
10. `phone`: `+…` and `00…` international, `(xxx) xxx-xxxx`, `xxx-xxx-xxxx`, CN landline
    `0xx(x)-xxxxxxx(x)`, CN mobile → `[PHONE]`.
11. `long_number`: any other run of ≥10 digits, even inside a word → `[NUMBER]`.

Counts are in the summary above: per file (message, attachment names, sender, alias), over all
feed rows (each field once), and for space descriptions. Redaction is heuristic and leans towards
over-masking: expect false positives (commit hashes, UUIDs, long ids and timestamps, some
`name.ext/` paths) and possibly misses (unusual token formats, secrets in prose).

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
  the same stripping to catch legacy rows, and then redacts. Re-stripping uses **today's** space
  names, so (rarely) a leading or trailing `@word` that has since become a space name is removed
  from real text, and a legacy `@OldName` tag for a since-renamed space is kept, leaving a hint at
  the label in the eval input.
- All tables are read in one read transaction, so spaces, targets and the feed are a consistent
  snapshot.
- `history` uses rows as stored now; rows deleted since (e.g. removed inter-space messages) are
  missing from it.
"#,
        limit = COMMS_ROUTER_HISTORY_LIMIT,
        snippet = COMMS_ROUTER_SNIPPET_MAX_CHARS,
        excluded = fmt_map(&dump.excluded_source_kinds),
        summary = summary(dump),
    )
}

/// Canonical form of `path` for containment checks: symlinks resolved on the longest existing
/// ancestor (the rest appended lexically), lowercased on case-insensitive platforms.
fn canonical_key(path: &Path) -> PathBuf {
    let mut existing = path;
    let mut rest = Vec::new();
    let base = loop {
        if let Ok(canon) = std::fs::canonicalize(existing) {
            break canon;
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                existing = parent;
            }
            _ => break existing.to_path_buf(),
        }
    };
    let full = rest.iter().rev().fold(base, |acc, name| acc.join(name));
    if cfg!(any(target_os = "macos", windows)) {
        PathBuf::from(full.to_string_lossy().to_lowercase())
    } else {
        full
    }
}

/// Refuses an output dir that is a symlink or resolves inside any `protected` dir.
fn check_out_dir(out_dir: &Path, protected: &[PathBuf]) -> Result<(), String> {
    if std::fs::symlink_metadata(out_dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!("refusing a symlinked output dir {}", out_dir.display()));
    }
    let out = canonical_key(out_dir);
    for dir in protected {
        let key = canonical_key(dir);
        if out.starts_with(&key) {
            return Err(format!(
                "refusing to write inside the data dir {}",
                dir.display()
            ));
        }
    }
    Ok(())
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
    // Never write into the data dir in use, the configured/default one, or `~/.horsie`, after
    // resolving symlinks (and case, on case-insensitive filesystems).
    let mut protected = vec![data_dir.clone(), horsie_core::resolve_data_dir(None)];
    protected.extend(home.as_ref().map(|h| h.join(".horsie")));
    check_out_dir(&out_dir, &protected)?;

    let store = SessionStore::open_read_only(&data_dir).map_err(|e| e.to_string())?;
    let dump = store
        .with_read_snapshot(|| build_dump(&store))
        .map_err(|e| e.to_string())??;
    drop(store);

    create_private_dir(&out_dir).map_err(|e| e.to_string())?;
    // Re-check now that the dir exists, in case it raced into a symlink.
    check_out_dir(&out_dir, &protected)?;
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
        let cases: &[(&str, &str, &str)] = &[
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
            ("call 0044 20 7946 0958 now", "call [PHONE] now", "phone"),
            ("call 010-12345678", "call [PHONE]", "phone"),
            ("call 4155550134", "call [NUMBER]", "long_number"),
            (
                "see github.com/org/private-repo/pull/12 now",
                "see [URL:github.com] now",
                "url_bare",
            ),
            (
                "visit www.Example.com/reset?code=abc123 now",
                "visit [URL:www.example.com] now",
                "url_bare",
            ),
            ("stripe sk_live_abcdefghijklmnop", "stripe [TOKEN]", "prefixed_token"),
            ("stripe rk_test_abcdefghijklmnop", "stripe [TOKEN]", "prefixed_token"),
            ("gl glpat-abcdefghij0123456789", "gl [TOKEN]", "prefixed_token"),
            ("hf hf_abcdefghijklmnopqrstuvwx", "hf [TOKEN]", "prefixed_token"),
            (
                "Authorization: Bearer abc123def456ghi",
                "Authorization: Bearer [REDACTED]",
                "credential",
            ),
            ("login password=hunter2!", "login password=[REDACTED]", "credential"),
            ("export GITHUB_TOKEN=abcd1234", "export GITHUB_TOKEN=[REDACTED]", "credential"),
            ("build v1735833600 done", "build v[NUMBER] done", "long_number"),
            (
                r#"{"api_key": "abcd1234"}"#,
                r#"{"api_key": "[REDACTED]"}"#,
                "credential",
            ),
            ("key Zk39QpLm27XcVb81NnRt5WqY", "key [KEY]", "opaque_key"),
            ("id 94a8bc38-b6e4-49a7-8dae-c1cf487ec671", "id [KEY]", "opaque_key"),
        ];
        for &(input, expected, category) in cases {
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
            "dates 2027-01-02 at 10:30:59",
            "path crates/server/src/comms_router.rs line 1024",
            "task-runner and desk-lamp",
            "email foo@Infra without a TLD",
            "migration comms_feed_items_backfill_v1 ran",
            "the token expired, rotate the password",
            "see README.md and Cargo.toml",
            "merged PR 231 with 1178 insertions",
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
        // A worker-session mirror: its alias carries the session title (user free text).
        let mut session = feed_item("a9", mins(4), infra_ref, "run the migration");
        session.source_kind = "user_to_session".into();
        session.recipient_alias = "@Infra · Reset login for jane@corp.com".into();
        session.recipient_session_title = Some("Reset login for jane@corp.com".into());
        store.insert_comms_feed_item(&session).unwrap();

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
        let dump = ro.with_read_snapshot(|| build_dump(&ro)).unwrap().unwrap();
        assert!(store.with_read_snapshot(|| ()).is_err(), "writable stores refuse snapshots");

        let row = dump.dataset.iter().find(|r| r["id"] == "zz").expect("zz row");
        assert_eq!(row["message"], "is prod deployed?");
        assert_eq!(row["true_targets"], json!(["Infra"]));
        assert_eq!(row["multi"], false);
        assert_eq!(row["history"].as_array().unwrap().len(), 8);
        // Identical to the live router's prompt except the session title's email is masked.
        assert!(expected.contains("jane@corp.com"));
        assert_eq!(
            row["prompt"].as_str().unwrap(),
            expected.replace("jane@corp.com", "[EMAIL]")
        );
        let history = &row["history"];
        assert_eq!(history[7]["recipient"], "@Infra · Reset login for [EMAIL]");
        for rows in [&dump.dataset, &dump.auto_routed, &dump.all_messages] {
            let text = serde_json::to_string(rows).unwrap();
            assert!(!text.contains("jane@corp.com"), "session title email leaked");
        }
        assert!(dump.feed_redactions.get("email").is_some_and(|n| *n >= 1));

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
        assert_eq!(dump.all_messages.len(), 9);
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
        assert_eq!(by_id("a9")["direction"], "user_to_space");
        assert_eq!(by_id("a9")["routed_by"], Value::Null);
        assert_eq!(by_id("a9")["recipients"], json!(["Infra"]));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
