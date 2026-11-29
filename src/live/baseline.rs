//! Behaviour baselines. For each program: which countries, networks and domains it usually talks
//! to, how much it moves in a day and which hours it is active in. Built from the stored traffic
//! history and kept locally. A worker raises an anomaly alert when a program steps outside that, and
//! "mark as normal" on the alert teaches the baseline. While a program is still learning, what it
//! finds is logged quietly (Alerts log only, no popup) and counts as usual. The rules are pure, so
//! the tests use synthetic histories and need no OS.

use super::alerts::AlertKind;
use super::asn;
use super::db::{AppRecord, BASE_ALERTED, BASE_LEARNED, BASE_NORMAL, BaselineItem, Db};
use super::geo::Geo;
use super::store::{Shared, Urgency, lock};
use crate::clock;
use crate::data::{BaselineAction, BaselineApp, BaselineDetail, BaselineEntry, BaselineKind, BaselineMark, BaselineOverview, BaselinePower, StatusNote};
use crate::settings::{NetInfoSource, Settings};
use crate::util::fmt_bytes;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

const DAY: i64 = 86_400;
const MB: f64 = 1024.0 * 1024.0;
/// A day never counts as a spike below this, whatever the history says.
const VOLUME_FLOOR: f64 = 50.0 * MB;
/// The smallest deviation the volume rule uses, so a flat history doesn't alert on noise.
const SPREAD_FLOOR: f64 = MB;
/// An hour with less traffic than this is not activity.
const BUSY_HOUR: f64 = MB;
/// How often the worker looks, in seconds.
const TICK_SECS: f64 = 60.0;
const DIM_COUNTRY: &str = "country";
const DIM_ASN: &str = "asn";
const DIM_HOUR: &str = "hour";
const DIM_VOLUME: &str = "volume";
const DIM_DOMAIN: &str = "domain";
const KV_CURSOR: &str = "baseline_cursor";
const KV_ASN_CURSOR: &str = "baseline_asn_cursor";
/// Unix time the baseline was first switched on (kept while it is off); "0" or missing before that and after a reset.
const KV_SINCE: &str = "baseline_since";
/// Unix time the baseline was switched off, while it is off after having been on; empty otherwise.
const KV_OFF_AT: &str = "baseline_off_at";
/// Earlier pauses as "start-end" pairs separated by commas: time that doesn't count toward learning.
const KV_PAUSES: &str = "baseline_pauses";
/// Followed by a program's id: when the user last reset that program, which starts its learning again.
const KV_APP_SINCE: &str = "baseline_app_since_";
/// Left off for longer than this, the baseline starts over.
const FORGET_AFTER: i64 = 30 * DAY;
/// How many known values an alert names as "usual".
const USUAL_SHOWN: usize = 4;
/// A program with at least this many usual domains (a browser, say) only logs new ones quietly.
const WIDE_DOMAINS: usize = 30;
/// The spike and hour checks need this many days of a program's history before they mean anything.
const STATS_MIN_DAYS: i64 = 2;
/// Second-level labels under which a country-code domain sells names (example.co.uk, example.com.au).
const SECOND_LEVEL: &[&str] = &["co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go", "gob", "mil", "nic", "ltd", "plc"];

pub fn median(values: &[f64]) -> f64 {
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    match v.len() {
        0 => 0.0,
        n if n % 2 == 1 => v[n / 2],
        n => (v[n / 2 - 1] + v[n / 2]) / 2.0,
    }
}

/// Median absolute deviation, scaled like a standard deviation for normal data. One huge day
/// barely moves it, unlike the mean and standard deviation.
pub fn mad(values: &[f64]) -> f64 {
    let m = median(values);
    let dev: Vec<f64> = values.iter().map(|v| (v - m).abs()).collect();
    median(&dev) * 1.4826
}

/// The most a day may move before it counts as a spike: the median plus five robust deviations.
pub fn volume_limit(daily: &[f64]) -> f64 {
    let m = median(daily);
    let spread = mad(daily).max(m / 10.0).max(SPREAD_FLOOR);
    (m + 5.0 * spread).max(VOLUME_FLOOR)
}

/// An hour is unusual when the program was active in it on fewer than a tenth of the `days` seen
/// (and on at least one day).
pub fn unusual_hour(days_active: u32, days: u32) -> bool {
    f64::from(days_active) < (f64::from(days) / 10.0).max(1.0)
}

/// A program that first appeared less than `learn_days` ago only learns and never alerts.
pub fn learning(first_seen: i64, now: i64, learn_days: u32) -> bool {
    now - first_seen < i64::from(learn_days) * DAY
}

/// Whether an alert for the same thing was raised within the throttle window.
pub fn throttled(alerted: i64, now: i64, hours: u32) -> bool {
    alerted > 0 && now - alerted < i64::from(hours) * 3600
}

/// Local day number and hour of the day for a unix time.
pub fn local_day_hour(ts: i64) -> (i64, u32) {
    let local = clock::to_local(ts);
    (local.div_euclid(DAY), (local.rem_euclid(DAY) / 3600) as u32)
}

/// For each hour of the day, on how many distinct days the program was active in it.
/// `active` holds one (local day, local hour) pair per busy bucket.
pub fn active_days_by_hour(active: &[(i64, u32)]) -> [u32; 24] {
    let distinct: BTreeSet<(i64, u32)> = active.iter().copied().collect();
    let mut out = [0u32; 24];
    for (_, hour) in distinct {
        if let Some(n) = out.get_mut(hour as usize) {
            *n += 1;
        }
    }
    out
}

/// Bytes for each of the `days` full days before today (oldest first, quiet days zero), and today's so far.
fn daily_volume(buckets: &[(i64, f64)], now: i64, days: u32) -> (Vec<f64>, f64) {
    let (today, _) = local_day_hour(now);
    let mut per_day: BTreeMap<i64, f64> = BTreeMap::new();
    for &(ts, bytes) in buckets {
        *per_day.entry(local_day_hour(ts).0).or_default() += bytes;
    }
    let history = (today - i64::from(days)..today).map(|d| per_day.get(&d).copied().unwrap_or(0.0)).collect();
    (history, per_day.get(&today).copied().unwrap_or(0.0))
}

/// For each hour of the day, on how many earlier days since `from` the program was active in it, and the bytes it has
/// moved in the current hour.
fn hour_activity(buckets: &[(i64, f64)], from: i64, now: i64) -> ([u32; 24], f64) {
    let (today, hour) = local_day_hour(now);
    let mut current = 0.0;
    let mut active = Vec::new();
    for (ts, bytes) in buckets.iter().filter(|(ts, b)| *ts >= from && *b > 0.0) {
        let (day, h) = local_day_hour(*ts);
        if day == today {
            if h == hour {
                current += bytes;
            }
            continue;
        }
        active.push((day, h));
    }
    (active_days_by_hour(&active), current)
}

/// How many days of a program's history the hour check judges against.
fn hour_days(first_seen: i64, now: i64, baseline_days: u32) -> u32 {
    i64::from(baseline_days).min((now - first_seen) / DAY).max(1) as u32
}

/// The alert text for a country the baseline didn't know, with the usual ones named.
pub fn country_why(usual: &[String]) -> String {
    format!("contacted a country it has not used before; usual: {}.", list(usual))
}

/// The AS number at the front of a net-info answer such as "AS15169 · Google LLC".
pub fn network_of(info: &str) -> Option<&str> {
    info.split(" · ").next().filter(|n| !n.is_empty())
}

/// The domain a host name belongs to, so the many hosts a service rotates through count once:
/// `a.b.github.com` is `github.com`, `www.bbc.co.uk` is `bbc.co.uk`. None for an address or a bare name.
pub fn domain_of(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    let n = labels.len();
    let country_sld = n >= 3 && labels[n - 1].len() == 2 && SECOND_LEVEL.contains(&labels[n - 2]);
    let keep = if country_sld { 3 } else { 2 };
    Some(labels[n - keep..].join("."))
}

pub fn domain_why(usual: &[String]) -> String {
    format!("contacted a domain it has not used before; usual: {}.", list(usual))
}

pub fn network_why(usual: &[String]) -> String {
    format!("contacted a network it has not used before; usual: {}.", list(usual))
}

pub fn volume_why(today: f64, median: f64, limit: f64) -> String {
    format!("moved {} today; usual about {} a day (limit {}).", fmt_bytes(today), fmt_bytes(median), fmt_bytes(limit))
}

pub fn hour_why(hour: u32, days_active: u32, days: u32) -> String {
    format!("was active at {hour:02}:00, an hour it was active in on only {days_active} of the last {days} days.")
}

fn list(values: &[String]) -> String {
    if values.is_empty() {
        return "none yet".into();
    }
    let mut s = values.iter().take(USUAL_SHOWN).cloned().collect::<Vec<_>>().join(", ");
    if values.len() > USUAL_SHOWN {
        s.push_str(&format!(" and {} more", values.len() - USUAL_SHOWN));
    }
    s
}

struct Worker {
    shared: Arc<Shared>,
    db: Db,
    geo: Geo,
    asn: Arc<asn::Resolver>,
    /// Scans each unanswered address has held the network cursor back for.
    asn_waits: HashMap<String, u32>,
    /// When the baseline was first switched on, and the pauses since; both read from the database each tick.
    since: i64,
    pauses: Vec<(i64, i64)>,
}

impl Worker {
    fn tick(&mut self, s: &Settings) {
        let now = clock::now_unix();
        // A failure (a locked database) leaves everything for the next tick: pruning before the pause is accounted for would lose items.
        let Ok((since, pauses)) = switch_on(&self.db, now) else { return };
        (self.since, self.pauses) = (since, pauses);
        if !self.shared.state().etw {
            self.shared.set_note("baseline", Some(StatusNote::warn("Behaviour baseline is paused: per-program traffic isn't being measured (run as administrator).")));
            return;
        }
        self.shared.set_note("baseline", None);
        let Ok(apps) = self.db.apps() else { return };
        self.learn_countries(now, s, &apps);
        if s.baseline_networks && s.net_info != NetInfoSource::Off {
            self.learn_networks(now, s, &apps);
        }
        let _ = self.db.prune_baseline(now, s.baseline_days);
        // The volume check looks one day further back than the hour check, so this window covers both.
        let Ok(history) = self.db.wan_buckets(now - (i64::from(s.baseline_days) + 1) * DAY, now + 1) else { return };
        for app in apps.iter().filter(|a| now - a.first_seen >= STATS_MIN_DAYS * DAY) {
            let Some(buckets) = history.get(&app.id) else { continue };
            self.check_volume(app, buckets, now, s);
            self.check_hours(app, buckets, now, s);
        }
    }

    /// Whether `app` is still learning: what it does is logged quietly and counts as usual. The learning
    /// period starts when the program first appeared or when the baseline was switched on, whichever is later,
    /// so switching it on doesn't raise an alert for everything long-known programs ever did. Time the
    /// baseline was off doesn't count.
    fn learning(&self, app: &AppRecord, now: i64, s: &Settings) -> bool {
        let start = app.first_seen.max(self.since).max(app_since(&self.db, app.id));
        learning(start + paused_since(&self.pauses, start, now), now, s.baseline_learn_days)
    }

    /// Countries (and domains) every program has contacted since the last scan, learned or checked against the baseline.
    fn learn_countries(&mut self, now: i64, s: &Settings, apps: &[AppRecord]) {
        let from = self.db.kv_get(KV_CURSOR).and_then(|v| v.parse().ok()).unwrap_or(0);
        let Ok(groups) = self.db.wan_remotes_since(from) else {
            return;
        };
        for (app_id, remote, _) in groups {
            let (Ok(ip), Some(app)) = (remote.parse::<IpAddr>(), apps.iter().find(|a| a.id == app_id)) else {
                continue;
            };
            let code = self.geo.place(ip).code();
            if code.is_empty() || code == "LOCAL" {
                continue;
            }
            self.observe(app, DIM_COUNTRY, &code, &format!("{remote} ({code})"), country_why, now, s);
            if s.baseline_domains
                && let Some(host) = self.db.app_hostname(app.id, &remote)
                && let Some(domain) = domain_of(&host)
            {
                self.observe(app, DIM_DOMAIN, &domain, &format!("{host} ({remote})"), domain_why, now, s);
            }
        }
        let newest = self.db.newest_bucket().unwrap_or(from);
        let _ = self.db.kv_set(KV_CURSOR, &newest.to_string());
    }

    /// Networks (AS numbers) from the net-info lookup. The lookup answers later, so addresses it hasn't resolved yet hold
    /// the cursor back until a later scan, but only for a few scans: one it never answers would otherwise make every scan
    /// re-read everything since, until that traffic expired.
    fn learn_networks(&mut self, now: i64, s: &Settings, apps: &[AppRecord]) {
        let from = self.db.kv_get(KV_ASN_CURSOR).and_then(|v| v.parse().ok()).unwrap_or(0);
        let Ok(groups) = self.db.wan_remotes_since(from) else {
            return;
        };
        let mut next = self.db.newest_bucket().unwrap_or(from);
        for (app_id, remote, first) in groups {
            let Some(app) = apps.iter().find(|a| a.id == app_id) else {
                continue;
            };
            let info = self.asn.get(&remote);
            let Some(network) = network_of(&info) else {
                if wait_for_answer(&mut self.asn_waits, &remote) {
                    next = next.min(first);
                }
                continue;
            };
            self.asn_waits.remove(&remote);
            self.observe(app, DIM_ASN, network, &format!("{remote} ({info})"), network_why, now, s);
        }
        let _ = self.db.kv_set(KV_ASN_CURSOR, &next.to_string());
    }

    /// Records that `app` used `val` in `dim`. A value the baseline doesn't know raises an alert unless
    /// the same alert was raised within the throttle window. While the program is learning (or, for
    /// domains, already uses very many) the alert is only logged quietly and the value counts as usual.
    #[allow(clippy::too_many_arguments)]
    fn observe(&mut self, app: &AppRecord, dim: &str, val: &str, target: &str, why: fn(&[String]) -> String, now: i64, s: &Settings) {
        let items = self.db.baseline_items(app.id, dim).unwrap_or_default();
        let usual: Vec<String> = items.iter().filter(|i| i.state != BASE_ALERTED).map(|i| i.val.clone()).collect();
        let existing = items.iter().find(|i| i.val == val).cloned();
        let mut item = existing.clone().unwrap_or_else(|| new_item(dim, val, now));
        item.last_seen = now;
        let known = existing.as_ref().is_some_and(|i| i.state != BASE_ALERTED);
        if known || existing.as_ref().is_some_and(|i| throttled(i.alerted, now, s.baseline_throttle_hours)) {
            self.save(app, &item);
            return;
        }
        let (text, quiet) = if self.learning(app, now, s) {
            (learning_note(why(&usual), true), true)
        } else if dim == DIM_DOMAIN && usual.len() >= WIDE_DOMAINS {
            (format!("{} (logged quietly: it uses many domains)", why(&usual)), true)
        } else {
            (why(&usual), false)
        };
        let country = if dim == DIM_COUNTRY { val } else { "" };
        item.alert_id = self.alert(app, AlertKind::AnomalyContact, &text, target, country, quiet);
        item.state = if quiet { BASE_LEARNED } else { BASE_ALERTED };
        item.alerted = now;
        self.save(app, &item);
    }

    /// Raises a volume spike once a day: today's bytes so far against the median and spread of the last `baseline_days` full days.
    fn check_volume(&mut self, app: &AppRecord, buckets: &[(i64, f64)], now: i64, s: &Settings) {
        let (today, _) = local_day_hour(now);
        let (history, used) = daily_volume(buckets, now, s.baseline_days);
        let limit = volume_limit(&history);
        if used <= limit {
            return;
        }
        let items = self.db.baseline_items(app.id, DIM_VOLUME).unwrap_or_default();
        let key = today.to_string();
        if items.iter().any(|i| i.val == key) {
            // One alert a day; a day the user marked normal stays quiet.
            return;
        }
        let mut item = new_item(DIM_VOLUME, &key, now);
        let quiet = self.learning(app, now, s);
        let text = learning_note(volume_why(used, median(&history), limit), quiet);
        item.alert_id = self.alert(app, AlertKind::AnomalyVolume, &text, "", "", quiet);
        item.state = BASE_ALERTED;
        item.alerted = now;
        self.save(app, &item);
    }

    /// Raises an alert when the program is busy now at an hour it has almost never been active in.
    fn check_hours(&mut self, app: &AppRecord, buckets: &[(i64, f64)], now: i64, s: &Settings) {
        let (_, hour) = local_day_hour(now);
        let (active, current) = hour_activity(buckets, now - i64::from(s.baseline_days) * DAY, now);
        if current < BUSY_HOUR {
            return;
        }
        let days = hour_days(app.first_seen, now, s.baseline_days);
        let days_active = active[hour as usize];
        if !unusual_hour(days_active, days) {
            return;
        }
        let items = self.db.baseline_items(app.id, DIM_HOUR).unwrap_or_default();
        let mut item = items.iter().find(|i| i.val == hour.to_string()).cloned().unwrap_or_else(|| new_item(DIM_HOUR, &hour.to_string(), now));
        if item.state == BASE_NORMAL || throttled(item.alerted, now, s.baseline_throttle_hours) {
            return;
        }
        let quiet = self.learning(app, now, s);
        let text = learning_note(hour_why(hour, days_active, days), quiet);
        item.alert_id = self.alert(app, AlertKind::AnomalyHour, &text, "", "", quiet);
        item.state = BASE_ALERTED;
        item.alerted = now;
        item.last_seen = now;
        self.save(app, &item);
    }

    /// Raises a baseline alert; a `quiet` one goes to the Alerts log only (see `Urgency::Quiet`).
    #[allow(clippy::too_many_arguments)]
    fn alert(&self, app: &AppRecord, kind: AlertKind, text: &str, target: &str, country: &str, quiet: bool) -> Option<i64> {
        let urgency = if quiet { Urgency::Quiet } else { Urgency::Normal };
        self.shared.alert_as(&self.db, kind, &app.name, text, target, country, urgency)
    }

    fn save(&self, app: &AppRecord, item: &BaselineItem) {
        let _ = self.db.save_baseline_item(app.id, item);
    }
}

/// Scans an address the net-info lookup hasn't answered may hold the network cursor back.
const ASN_WAIT_SCANS: u32 = 5;

/// True while `remote` may still hold the cursor back for its answer; counts this scan against it. Past the limit it
/// is skipped (its network is not learned from that traffic).
fn wait_for_answer(waits: &mut HashMap<String, u32>, remote: &str) -> bool {
    if waits.len() > 10_000 {
        waits.clear();
    }
    let n = waits.entry(remote.to_owned()).or_default();
    *n += 1;
    *n <= ASN_WAIT_SCANS
}

/// When the baseline was switched on, from the stored value: a saved time is kept, and with none
/// (first switch-on, after it was off, or from a version that didn't store it) it is now and must be saved.
fn switched_on_at(stored: Option<&str>, now: i64) -> (i64, bool) {
    match stored.and_then(|v| v.parse::<i64>().ok()) {
        Some(t) if t > 0 => (t, false),
        _ => (now, true),
    }
}

/// Notes that the baseline is off. Only one that has been on has anything to resume later.
fn switch_off(db: &Db, now: i64) -> rusqlite::Result<()> {
    if stored_time(db, KV_SINCE).is_some() && stored_time(db, KV_OFF_AT).is_none() {
        db.kv_set(KV_OFF_AT, &now.to_string())?;
    }
    Ok(())
}

/// Readies the stored baseline for a tick while it is on, and returns when it was switched on and its pauses.
/// After a switch-off it carries on where it stopped, or starts over if it was off for more than `FORGET_AFTER`
/// (keeping what was marked normal). Traffic from the time it was off is neither learned nor alerted on.
fn switch_on(db: &Db, now: i64) -> rusqlite::Result<(i64, Vec<(i64, i64)>)> {
    db.transaction(|db| {
        if let Some(off) = stored_time(db, KV_OFF_AT) {
            if now - off > FORGET_AFTER {
                start_over(db, true)?;
            } else {
                db.shift_baseline((now - off).max(0), now)?;
                let mut pauses = stored_pauses(db);
                pauses.push((off, now));
                db.kv_set(KV_PAUSES, &format_pauses(&pauses))?;
                db.kv_set(KV_OFF_AT, "")?;
                skip_to_now(db)?;
            }
        }
        let (since, store) = switched_on_at(db.kv_get(KV_SINCE).as_deref(), now);
        if store {
            db.kv_set(KV_SINCE, &since.to_string())?;
        }
        Ok((since, stored_pauses(db)))
    })
}

/// The user's reset: forgets everything learned, including what was marked normal. Learning starts again from now.
pub fn reset(db: &Db) -> rusqlite::Result<()> {
    db.transaction(|db| start_over(db, false))
}

fn start_over(db: &Db, keep_normal: bool) -> rusqlite::Result<()> {
    db.forget_baseline(keep_normal)?;
    for key in [KV_PAUSES, KV_OFF_AT] {
        db.kv_set(key, "")?;
    }
    db.kv_set(KV_SINCE, "0")?;
    db.kv_delete_prefix(KV_APP_SINCE)?;
    skip_to_now(db)
}

/// Moves both scan cursors to the newest traffic, so older traffic is not learned or checked.
fn skip_to_now(db: &Db) -> rusqlite::Result<()> {
    let newest = db.newest_bucket()?.to_string();
    db.kv_set(KV_CURSOR, &newest)?;
    db.kv_set(KV_ASN_CURSOR, &newest)
}

/// A stored unix time; None when missing, empty or zero.
fn stored_time(db: &Db, key: &str) -> Option<i64> {
    db.kv_get(key).and_then(|v| v.parse::<i64>().ok()).filter(|t| *t > 0)
}

fn stored_pauses(db: &Db) -> Vec<(i64, i64)> {
    let stored = db.kv_get(KV_PAUSES).unwrap_or_default();
    stored.split(',').filter_map(|p| p.split_once('-')).filter_map(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?))).collect()
}

/// Pauses that ended over a year before the latest one are dropped: no learning period reaches back that far.
fn format_pauses(pauses: &[(i64, i64)]) -> String {
    let newest = pauses.iter().map(|p| p.1).max().unwrap_or(0);
    pauses.iter().filter(|p| newest - p.1 <= 365 * DAY).map(|(a, b)| format!("{a}-{b}")).collect::<Vec<_>>().join(",")
}

/// Seconds of `[start, now)` the baseline was off.
fn paused_since(pauses: &[(i64, i64)], start: i64, now: i64) -> i64 {
    pauses.iter().map(|&(a, b)| (b.min(now) - a.max(start)).max(0)).sum()
}

/// When the user last reset this program's baseline; 0 if never.
fn app_since(db: &Db, app_id: i64) -> i64 {
    stored_time(db, &format!("{KV_APP_SINCE}{app_id}")).unwrap_or(0)
}

// ---- the Baseline view ----

fn dim_of(kind: BaselineKind) -> &'static str {
    match kind {
        BaselineKind::Country => DIM_COUNTRY,
        BaselineKind::Domain => DIM_DOMAIN,
        BaselineKind::Network => DIM_ASN,
        BaselineKind::Hour => DIM_HOUR,
        BaselineKind::Volume => DIM_VOLUME,
    }
}

fn kind_of(dim: &str) -> Option<BaselineKind> {
    [BaselineKind::Country, BaselineKind::Domain, BaselineKind::Network, BaselineKind::Hour, BaselineKind::Volume].into_iter().find(|k| dim_of(*k) == dim)
}

/// Everything the view needs, read once for all programs.
struct Snapshot {
    power: BaselinePower,
    now: i64,
    /// The time learning is counted up to: when it was switched off, while it is off.
    learn_now: i64,
    since: i64,
    pauses: Vec<(i64, i64)>,
    apps: Vec<AppRecord>,
    history: HashMap<i64, Vec<(i64, f64)>>,
    items: HashMap<i64, Vec<BaselineItem>>,
}

impl Snapshot {
    fn read(db: &Db, s: &Settings, now: i64) -> rusqlite::Result<Self> {
        let since = stored_time(db, KV_SINCE);
        let off_at = stored_time(db, KV_OFF_AT);
        let power = if s.baseline {
            BaselinePower::On
        } else if since.is_some() {
            let left = FORGET_AFTER - off_at.map_or(0, |off| now - off);
            BaselinePower::Off { forgets_in_days: ((left.max(0) + DAY - 1) / DAY) as u32 }
        } else {
            BaselinePower::Never
        };
        let mut items: HashMap<i64, Vec<BaselineItem>> = HashMap::new();
        for (app, item) in db.behaviour_items()? {
            items.entry(app).or_default().push(item);
        }
        // Programs the user hid, or keeps off the record, stay out of this view too.
        let incognito: Vec<String> = s.incognito_apps.iter().map(|p| p.to_lowercase()).collect();
        let mut apps = db.apps()?;
        apps.retain(|a| !incognito.contains(&a.key) && !s.hidden_apps.contains(&a.key));
        let history = db.wan_buckets(now - (i64::from(s.baseline_days) + 1) * DAY, now + 1)?;
        Ok(Self {
            power,
            now,
            learn_now: if s.baseline { now } else { off_at.unwrap_or(now) },
            // Switched on and not yet checked: learning starts now.
            since: since.unwrap_or(if s.baseline { now } else { 0 }),
            pauses: stored_pauses(db),
            apps,
            history,
            items,
        })
    }

    /// The view lists a program the baseline holds something about, or one with traffic to judge.
    fn listed(&self, app: &AppRecord) -> bool {
        self.items.contains_key(&app.id) || self.history.contains_key(&app.id)
    }

    fn summary(&self, db: &Db, s: &Settings, app: &AppRecord) -> BaselineApp {
        let buckets = self.history.get(&app.id).map_or(&[][..], Vec::as_slice);
        let (history, today) = daily_volume(buckets, self.now, s.baseline_days);
        let learning_days_left = (self.power != BaselinePower::Never)
            .then(|| {
                let start = app.first_seen.max(self.since).max(app_since(db, app.id));
                let ends = start + paused_since(&self.pauses, start, self.learn_now) + i64::from(s.baseline_learn_days) * DAY;
                let left = ends - self.learn_now;
                (left > 0).then(|| ((left + DAY - 1) / DAY) as u32)
            })
            .flatten();
        BaselineApp {
            id: app.id,
            key: app.key.clone(),
            name: app.name.clone(),
            path: app.path.clone(),
            icon: super::apps::icon_for(&app.path),
            learning_days_left,
            enough_history: self.now - app.first_seen >= STATS_MIN_DAYS * DAY,
            usual_day: median(&history),
            today,
            limit: volume_limit(&history),
            flagged: self.items.get(&app.id).map_or(0, |i| i.iter().filter(|i| i.state == BASE_ALERTED).count()),
        }
    }
}

pub fn overview(db: &Db, s: &Settings, now: i64) -> rusqlite::Result<BaselineOverview> {
    let snap = Snapshot::read(db, s, now)?;
    let apps = snap.apps.iter().filter(|a| snap.listed(a)).map(|a| snap.summary(db, s, a)).collect();
    Ok(BaselineOverview { power: snap.power, apps })
}

/// One program's baseline; `networks` names AS numbers where the name is already known.
pub fn detail(db: &Db, s: &Settings, app_id: i64, now: i64, networks: &HashMap<String, String>) -> rusqlite::Result<Option<BaselineDetail>> {
    let snap = Snapshot::read(db, s, now)?;
    let Some(app) = snap.apps.iter().find(|a| a.id == app_id && snap.listed(a)) else { return Ok(None) };
    let summary = snap.summary(db, s, app);
    let buckets = snap.history.get(&app.id).map_or(&[][..], Vec::as_slice);
    let (mut daily, today) = daily_volume(buckets, now, s.baseline_days);
    daily.push(today);
    let (active_days, _) = hour_activity(buckets, now - i64::from(s.baseline_days) * DAY, now);
    let mut entries: Vec<BaselineEntry> = snap.items.get(&app.id).into_iter().flatten().filter_map(|i| entry(i, networks)).collect();
    entries.sort_by(|a, b| (b.mark == BaselineMark::Flagged).cmp(&(a.mark == BaselineMark::Flagged)).then_with(|| b.last_seen.cmp(&a.last_seen)).then_with(|| a.label.cmp(&b.label)));
    Ok(Some(BaselineDetail { app: summary, daily, active_days, days_seen: hour_days(app.first_seen, now, s.baseline_days), entries }))
}

fn entry(i: &BaselineItem, networks: &HashMap<String, String>) -> Option<BaselineEntry> {
    let kind = kind_of(&i.dim)?;
    let country = (kind == BaselineKind::Country).then(|| super::store::country_of(&i.val)).flatten();
    let label = match kind {
        BaselineKind::Country => country.map_or_else(|| i.val.clone(), |c| c.name().to_owned()),
        BaselineKind::Domain => i.val.clone(),
        BaselineKind::Network => networks.get(&i.val).map_or_else(|| i.val.clone(), |name| format!("{} \u{b7} {name}", i.val)),
        BaselineKind::Hour => format!("Active at {:0>2}:00", i.val),
        // The value is the local day number; noon keeps it on that date in any time zone.
        BaselineKind::Volume => i.val.parse::<i64>().map_or_else(|_| i.val.clone(), |day| format!("Traffic spike on {}", clock::fmt_date(day * DAY + DAY / 2))),
    };
    let mark = match i.state {
        BASE_ALERTED => BaselineMark::Flagged,
        BASE_NORMAL => BaselineMark::Normal,
        _ => BaselineMark::Usual,
    };
    Some(BaselineEntry { kind, value: i.val.clone(), label, country, first_seen: i.first_seen, last_seen: i.last_seen, mark })
}

/// Applies a change from the view. False when the entry it names is already gone.
pub fn act(db: &Db, action: &BaselineAction, now: i64) -> rusqlite::Result<bool> {
    match action {
        BaselineAction::MarkNormal { app, kind, value } => db.mark_item_normal(*app, dim_of(*kind), value, now),
        BaselineAction::Forget { app, kind, value } => db.delete_baseline_item(*app, dim_of(*kind), value),
        BaselineAction::ResetApp { app } => db.transaction(|db| {
            db.forget_app_baseline(*app)?;
            db.kv_set(&format!("{KV_APP_SINCE}{app}"), &now.to_string())?;
            Ok(true)
        }),
    }
}

/// Marks an alert raised while its program is learning, which is only logged.
fn learning_note(text: String, learning: bool) -> String {
    if learning { format!("{text} (logged while learning)") } else { text }
}

fn new_item(dim: &str, val: &str, now: i64) -> BaselineItem {
    BaselineItem { dim: dim.into(), val: val.into(), first_seen: now, last_seen: now, state: BASE_LEARNED, alerted: 0, alert_id: None }
}

pub fn run(shared: Arc<Shared>, asn: Arc<asn::Resolver>) {
    let Ok(db) = shared.open_db() else {
        shared.set_note("baseline", Some(StatusNote::warn("Behaviour baseline is off: the database couldn't be opened.")));
        return;
    };
    let geo = Geo::open(shared.settings().geo_path().as_deref());
    let mut w = Worker { shared: shared.clone(), db, geo, asn, asn_waits: HashMap::new(), since: 0, pauses: Vec::new() };
    while shared.sleep(TICK_SECS) {
        let s = shared.settings();
        // A reset from Settings waits for this, so a check in progress can't write back what it forgets.
        let _busy = lock(&shared.baseline_busy);
        if s.baseline {
            w.tick(&s);
        } else {
            let _ = switch_off(&w.db, clock::now_unix());
            shared.set_note("baseline", None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_the_lookup_never_answers_stops_holding_the_cursor() {
        let mut waits = HashMap::new();
        for _ in 0..ASN_WAIT_SCANS {
            assert!(wait_for_answer(&mut waits, "203.0.113.9"));
        }
        assert!(!wait_for_answer(&mut waits, "203.0.113.9"));
        assert!(wait_for_answer(&mut waits, "198.51.100.1"), "each address has its own count");
    }

    #[test]
    fn median_and_mad_ignore_one_huge_day() {
        assert_eq!(median(&[]), 0.0);
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[1.0, 2.0, 3.0, 4.0]), 2.5);
        // One 2 GB day moves the median very little, while the mean would jump.
        let mut days = vec![100.0 * MB; 13];
        days.push(2048.0 * MB);
        assert_eq!(median(&days), 100.0 * MB);
        assert!(mad(&days) < 1.0 * MB);
    }

    #[test]
    fn volume_limit_flags_only_real_spikes() {
        // Around 100 MB a day with some noise.
        let noisy: Vec<f64> = (0..14).map(|i| (95.0 + f64::from(i % 5) * 2.0) * MB).collect();
        let limit = volume_limit(&noisy);
        assert!(110.0 * MB <= limit, "a normal day must stay under {limit}");
        assert!(2048.0 * MB > limit, "2 GB is a spike");
    }

    #[test]
    fn flat_history_uses_the_floors() {
        // No spread at all: the floor keeps a 10 MB day from alerting, a 60 MB day is still under the 50 MB floor only when the median is small.
        let flat = [10.0 * MB; 14];
        assert_eq!(volume_limit(&flat), VOLUME_FLOOR);
        assert!(volume_limit(&flat) > 10.0 * MB);
        assert_eq!(volume_limit(&[]), VOLUME_FLOOR);
    }

    #[test]
    fn hours_outside_the_usual_span_are_unusual() {
        // Active 08:00 to 23:00 on all 14 days, never at 03:00.
        let mut active = Vec::new();
        for day in 0..14 {
            for h in 8..23 {
                active.push((day, h));
            }
        }
        let counts = active_days_by_hour(&active);
        assert!(unusual_hour(counts[3], 14));
        assert!(!unusual_hour(counts[10], 14));
        // One past 03:00 day out of 14 is still under the 10% line.
        let once = active_days_by_hour(&[(0, 3)]);
        assert!(unusual_hour(once[3], 14));
        // The same day repeated at one hour counts once.
        assert_eq!(active_days_by_hour(&[(0, 3), (0, 3), (1, 3)])[3], 2);
    }

    #[test]
    fn learning_and_throttle_windows() {
        let day = DAY;
        let now = 100 * day;
        assert!(learning(now - 3 * day, now, 7));
        assert!(!learning(now - 7 * day, now, 7));
        assert!(throttled(now - 3600, now, 24));
        assert!(!throttled(now - 25 * 3600, now, 24));
        assert!(!throttled(0, now, 24), "never alerted is not throttled");
    }

    #[test]
    fn hosts_group_by_domain() {
        assert_eq!(domain_of("a.b.cdn.github.com").as_deref(), Some("github.com"));
        assert_eq!(domain_of("GitHub.com.").as_deref(), Some("github.com"));
        assert_eq!(domain_of("www.bbc.co.uk").as_deref(), Some("bbc.co.uk"));
        assert_eq!(domain_of("shop.example.com.au").as_deref(), Some("example.com.au"));
        // A two-letter top-level domain without a sold second level keeps two labels.
        assert_eq!(domain_of("api.example.de").as_deref(), Some("example.de"));
        assert_eq!(domain_of("co.uk").as_deref(), Some("co.uk"));
        assert_eq!(domain_of("localhost"), None);
        assert_eq!(domain_of("203.0.113.7"), None);
        assert_eq!(domain_of("2001:db8::1"), None);
        assert_eq!(domain_of("bad..name"), None);
        assert!(domain_why(&["github.com".into()]).contains("domain it has not used before; usual: github.com."));
    }

    #[test]
    fn learning_starts_when_the_baseline_is_switched_on() {
        assert_eq!(switched_on_at(Some("1000"), 5000), (1000, false), "a saved switch-on time is kept");
        assert_eq!(switched_on_at(Some("0"), 5000), (5000, true), "switched off before: a new learning period");
        assert_eq!(switched_on_at(None, 5000), (5000, true));
        assert_eq!(switched_on_at(Some("junk"), 5000), (5000, true));
        // A program known for 30 days is still learning a day after the baseline was switched on.
        let now = 100 * DAY;
        let (first_seen, since) = (now - 30 * DAY, now - DAY);
        assert!(learning(first_seen.max(since), now, 7));
        assert!(!learning(first_seen.max(now - 8 * DAY), now, 7));
    }

    fn item(dim: &str, val: &str, state: u8, seen: i64) -> BaselineItem {
        BaselineItem { dim: dim.into(), val: val.into(), first_seen: seen, last_seen: seen, state, alerted: 0, alert_id: None }
    }

    fn values(db: &Db, dim: &str) -> Vec<String> {
        db.baseline_items(1, dim).unwrap().into_iter().map(|i| i.val).collect()
    }

    #[test]
    fn a_short_pause_resumes_where_it_stopped() {
        let db = Db::memory();
        let start = 100 * DAY;
        assert_eq!(switch_on(&db, start).unwrap(), (start, vec![]));
        db.save_baseline_item(1, &item(DIM_COUNTRY, "DE", BASE_LEARNED, start + DAY)).unwrap();
        // Off two days in, back 20 days later. A later off tick doesn't move the switch-off time.
        switch_off(&db, start + 2 * DAY).unwrap();
        switch_off(&db, start + 3 * DAY).unwrap();
        let back = start + 22 * DAY;
        let (since, pauses) = switch_on(&db, back).unwrap();
        assert_eq!((since, pauses.clone()), (start, vec![(start + 2 * DAY, back)]));
        db.prune_baseline(back, 14).unwrap();
        assert_eq!(values(&db, DIM_COUNTRY), ["DE"], "the pause doesn't count toward forgetting");
        assert_eq!(db.baseline_items(1, DIM_COUNTRY).unwrap()[0].last_seen, start + 21 * DAY);
        // Two of the seven learning days were used before the pause, so five remain.
        let learns = |first_seen: i64, now: i64| learning(first_seen + paused_since(&pauses, first_seen, now), now, 7);
        assert!(learns(since, back + 4 * DAY));
        assert!(!learns(since, back + 5 * DAY));
        // A program first seen during the pause gets its whole learning period from the switch-on.
        assert!(learns(start + 10 * DAY, back + 6 * DAY));
        assert!(!learns(start + 10 * DAY, back + 7 * DAY));
        assert_eq!(switch_on(&db, back + DAY).unwrap(), (start, pauses.clone()), "staying on adds no pause");
    }

    #[test]
    fn left_off_over_thirty_days_starts_over() {
        let db = Db::memory();
        let start = 100 * DAY;
        switch_on(&db, start).unwrap();
        db.save_baseline_item(1, &item(DIM_COUNTRY, "DE", BASE_LEARNED, start)).unwrap();
        db.save_baseline_item(1, &item(DIM_COUNTRY, "NL", BASE_NORMAL, start)).unwrap();
        switch_off(&db, start + DAY).unwrap();
        let back = start + DAY + FORGET_AFTER + 1;
        assert_eq!(switch_on(&db, back).unwrap(), (back, vec![]));
        assert_eq!(values(&db, DIM_COUNTRY), ["NL"], "only what was marked normal stays");
    }

    #[test]
    fn reset_forgets_the_baseline_and_nothing_else() {
        let db = Db::memory();
        let start = 100 * DAY;
        switch_on(&db, start).unwrap();
        db.save_baseline_item(1, &item(DIM_COUNTRY, "NL", BASE_NORMAL, start)).unwrap();
        db.save_baseline_item(1, &item("dns_tunnel", "example.com", BASE_NORMAL, start)).unwrap();
        reset(&db).unwrap();
        assert!(values(&db, DIM_COUNTRY).is_empty());
        assert_eq!(values(&db, "dns_tunnel"), ["example.com"], "DNS tunnelling shares the table");
        assert_eq!(switch_on(&db, start + DAY).unwrap(), (start + DAY, vec![]));
    }

    #[test]
    fn a_baseline_never_switched_on_has_nothing_to_resume() {
        let db = Db::memory();
        switch_off(&db, 100 * DAY).unwrap();
        assert_eq!(db.kv_get(KV_OFF_AT), None);
        // A database from 1.27 that was switched off stored "0": it learns afresh, as it did before.
        db.kv_set(KV_SINCE, "0").unwrap();
        switch_off(&db, 100 * DAY).unwrap();
        assert_eq!(switch_on(&db, 200 * DAY).unwrap(), (200 * DAY, vec![]));
        assert_eq!(db.kv_get(KV_CURSOR), None, "a first switch-on still learns the stored history");
    }

    #[test]
    fn upgrading_a_running_baseline_changes_nothing() {
        let db = Db::memory();
        db.kv_set(KV_SINCE, "1000").unwrap();
        db.kv_set(KV_CURSOR, "600").unwrap();
        db.save_baseline_item(1, &item(DIM_COUNTRY, "DE", BASE_LEARNED, 1000)).unwrap();
        assert_eq!(switch_on(&db, 5000).unwrap(), (1000, vec![]));
        assert_eq!(db.kv_get(KV_CURSOR).as_deref(), Some("600"));
        assert_eq!(db.baseline_items(1, DIM_COUNTRY).unwrap(), vec![item(DIM_COUNTRY, "DE", BASE_LEARNED, 1000)]);
    }

    /// A database with one program, first seen `age` days ago, that moved `mb` MB to one address on each of them.
    fn one_program(age: i64, now: i64) -> Db {
        let mut db = Db::memory();
        let id = db.insert_app(&AppRecord { key: r"c:\a\tool.exe".into(), path: r"C:\a\tool.exe".into(), name: "tool.exe".into(), first_seen: now - age * DAY, ..Default::default() }).unwrap();
        for d in 0..age {
            let row = crate::live::db::TrafficDelta { app_id: id, remote: "203.0.113.7".into(), proto: "TCP".into(), kind: crate::live::db::KIND_WAN, down: (10.0 * MB) as u64, up: 0 };
            db.add_traffic(now - d * DAY - 60, &[row]).unwrap();
        }
        db
    }

    fn switched_on_settings() -> Settings {
        let mut s = Settings::default();
        s.baseline = true;
        s
    }

    #[test]
    fn the_view_shows_status_volume_and_entries() {
        let now = clock::now_unix();
        let db = one_program(20, now);
        let s = switched_on_settings();
        switch_on(&db, now - 20 * DAY).unwrap();
        let id = db.apps().unwrap()[0].id;
        db.save_baseline_item(id, &item(DIM_COUNTRY, "DE", BASE_LEARNED, now - 100)).unwrap();
        db.save_baseline_item(id, &item(DIM_ASN, "AS64500", BASE_ALERTED, now - 200)).unwrap();
        db.save_baseline_item(0, &item("dns_tunnel", "example.com", BASE_ALERTED, now)).unwrap();
        let o = overview(&db, &s, now).unwrap();
        assert_eq!(o.power, BaselinePower::On);
        let [app] = &o.apps[..] else { panic!("{:?}", o.apps) };
        assert_eq!((app.flagged, app.learning_days_left, app.enough_history), (1, None, true));
        assert!(app.today > 0.0 && app.limit >= VOLUME_FLOOR);
        let names = HashMap::from([("AS64500".to_owned(), "Example Net".to_owned())]);
        let d = detail(&db, &s, id, now, &names).unwrap().unwrap();
        assert_eq!(d.daily.len(), s.baseline_days as usize + 1);
        assert_eq!(d.daily.last().copied(), Some(d.app.today));
        let labels: Vec<&str> = d.entries.iter().map(|e| e.label.as_str()).collect();
        assert_eq!(labels, ["AS64500 \u{b7} Example Net", "Germany"], "flagged first");
        assert!(detail(&db, &s, id + 1, now, &names).unwrap().is_none());
        let mut hidden = s.clone();
        hidden.hidden_apps = vec![r"c:\a\tool.exe".into()];
        assert!(overview(&db, &hidden, now).unwrap().apps.is_empty());
        let mut incognito = s;
        incognito.incognito_apps = vec![r"C:\a\Tool.exe".into()];
        assert!(overview(&db, &incognito, now).unwrap().apps.is_empty());
    }

    #[test]
    fn the_view_acts_on_entries_and_resets_one_program() {
        let now = clock::now_unix();
        let db = one_program(20, now);
        let s = switched_on_settings();
        switch_on(&db, now - 20 * DAY).unwrap();
        let id = db.apps().unwrap()[0].id;
        db.save_baseline_item(id, &item(DIM_COUNTRY, "DE", BASE_ALERTED, now)).unwrap();
        db.save_baseline_item(id, &item(DIM_DOMAIN, "example.com", BASE_LEARNED, now)).unwrap();
        db.save_baseline_item(id + 1, &item(DIM_DOMAIN, "other.example", BASE_LEARNED, now)).unwrap();
        let entry = |kind, value: &str| (id, kind, value.to_owned());
        let (app, kind, value) = entry(BaselineKind::Country, "DE");
        assert!(act(&db, &BaselineAction::MarkNormal { app, kind, value }, now).unwrap());
        assert_eq!(db.baseline_items(id, DIM_COUNTRY).unwrap()[0].state, BASE_NORMAL);
        let (app, kind, value) = entry(BaselineKind::Domain, "example.com");
        let forget = BaselineAction::Forget { app, kind, value };
        assert!(act(&db, &forget, now).unwrap());
        assert!(!act(&db, &forget, now).unwrap(), "already gone");
        assert!(act(&db, &BaselineAction::ResetApp { app: id }, now).unwrap());
        assert!(db.baseline_items(id, DIM_COUNTRY).unwrap().is_empty(), "marked entries go too");
        assert_eq!(db.baseline_items(id + 1, DIM_DOMAIN).unwrap().len(), 1, "other programs keep theirs");
        assert_eq!(overview(&db, &s, now + 60).unwrap().apps[0].learning_days_left, Some(s.baseline_learn_days));
        reset(&db).unwrap();
        assert_eq!(app_since(&db, id), 0, "the full reset clears per-program ones");
    }

    #[test]
    fn the_view_says_when_the_baseline_is_off() {
        let now = clock::now_unix();
        let db = one_program(20, now);
        let off = Settings::default();
        assert!(!off.baseline);
        let o = overview(&db, &off, now).unwrap();
        assert_eq!((o.power, o.apps[0].learning_days_left), (BaselinePower::Never, None));
        // Switched off two days into learning, five days ago: the learning days left don't run down meanwhile.
        switch_on(&db, now - 7 * DAY).unwrap();
        switch_off(&db, now - 5 * DAY).unwrap();
        let o = overview(&db, &off, now).unwrap();
        assert_eq!(o.power, BaselinePower::Off { forgets_in_days: 25 });
        assert_eq!(o.apps[0].learning_days_left, Some(off.baseline_learn_days - 2));
    }

    #[test]
    fn pauses_round_trip_and_old_ones_drop() {
        let db = Db::memory();
        db.kv_set(KV_PAUSES, &format_pauses(&[(DAY, 2 * DAY), (500 * DAY, 501 * DAY)])).unwrap();
        assert_eq!(stored_pauses(&db), [(500 * DAY, 501 * DAY)]);
        assert_eq!(paused_since(&[(10, 20), (30, 40)], 15, 35), 10);
    }

    #[test]
    fn learning_alerts_say_so() {
        assert_eq!(learning_note("x".into(), false), "x");
        assert_eq!(learning_note("x".into(), true), "x (logged while learning)");
    }

    #[test]
    fn app_hostname_is_per_program() {
        let db = Db::memory();
        db.set_app_hostname(1, "203.0.113.7", "a.github.com", 0).unwrap();
        assert_eq!(db.app_hostname(1, "203.0.113.7").as_deref(), Some("a.github.com"));
        assert_eq!(db.app_hostname(2, "203.0.113.7"), None, "another program's name for a shared address is not used");
    }

    #[test]
    fn network_comes_from_the_answer_front() {
        assert_eq!(network_of("AS15169 · Google LLC"), Some("AS15169"));
        assert_eq!(network_of(""), None);
    }

    #[test]
    fn alert_text_says_why() {
        assert!(country_why(&["US".into(), "NL".into()]).contains("usual: US, NL."));
        assert!(country_why(&[]).contains("usual: none yet."));
        let many: Vec<String> = ["A", "B", "C", "D", "E", "F"].iter().map(|s| s.to_string()).collect();
        assert!(country_why(&many).ends_with("usual: A, B, C, D and 2 more."));
        assert!(hour_why(3, 0, 14).starts_with("was active at 03:00"));
        assert!(volume_why(1800.0 * MB, 120.0 * MB, 200.0 * MB).contains("moved 1.8 GB today"));
    }

    /// Synthetic history: `days` days, each active 08:00-22:00 and moving 100 MB spread over those hours,
    /// all for app 1 to one address. Returns the database and the time just after the history.
    fn seeded(days: i64) -> (Db, i64) {
        let mut db = Db::memory();
        let now = clock::now_unix();
        let start = now - days * DAY;
        for d in 0..days {
            for h in 8..22 {
                let ts = start + d * DAY + h * 3600;
                let down = (100.0 * MB / 14.0) as u64;
                let row = crate::live::db::TrafficDelta { app_id: 1, remote: "203.0.113.7".into(), proto: "TCP".into(), kind: crate::live::db::KIND_WAN, down, up: 0 };
                db.add_traffic(ts, &[row]).unwrap();
            }
        }
        (db, now)
    }

    #[test]
    fn synthetic_history_reads_back_per_hour() {
        let (db, now) = seeded(14);
        let buckets = db.wan_buckets(now - 14 * DAY, now + 1).unwrap().remove(&1).unwrap();
        let active: Vec<(i64, u32)> = buckets.iter().map(|(ts, _)| local_day_hour(*ts)).collect();
        let counts = active_days_by_hour(&active);
        // Seeded busy for 14 hours a day. A daylight-saving change inside the window shifts those hours
        // by one, so most busy hours reach every day and the rest reach most of them.
        assert!(counts.iter().filter(|&&c| c >= 13).count() >= 10, "{counts:?}");
        assert!(counts.iter().filter(|&&c| c == 0).count() >= 8, "{counts:?}");
        assert!(buckets.iter().map(|(_, b)| b).sum::<f64>() > 90.0 * MB);
    }

    #[test]
    fn wan_buckets_are_per_program_internet_only_and_windowed() {
        let mut db = Db::memory();
        let row = |app_id, remote: &str, kind, down| crate::live::db::TrafficDelta { app_id, remote: remote.into(), proto: "TCP".into(), kind, down, up: 1 };
        let wan = crate::live::db::KIND_WAN;
        db.add_traffic(6000, &[row(1, "203.0.113.7", wan, 10), row(1, "203.0.113.8", wan, 20), row(2, "203.0.113.7", wan, 5), row(1, "192.168.1.1", crate::live::db::KIND_LAN, 999)]).unwrap();
        db.add_traffic(600, &[row(1, "203.0.113.7", wan, 7)]).unwrap();
        let got = db.wan_buckets(6000, 6001).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[&1], vec![(6000, 32.0)], "two addresses summed, local and older traffic left out");
        assert_eq!(got[&2], vec![(6000, 6.0)]);
    }

    #[test]
    fn baseline_items_round_trip_and_mark_normal() {
        let db = Db::memory();
        let now = 1_000_000;
        let item = BaselineItem { dim: DIM_COUNTRY.into(), val: "DE".into(), first_seen: now, last_seen: now, state: BASE_ALERTED, alerted: now, alert_id: Some(42) };
        db.save_baseline_item(1, &item).unwrap();
        assert_eq!(db.baseline_items(1, DIM_COUNTRY).unwrap(), vec![item.clone()]);
        assert!(db.baseline_items(2, DIM_COUNTRY).unwrap().is_empty());
        assert!(db.markable_alerts().unwrap().contains(&42));
        assert!(db.mark_normal(42, now + 10).unwrap());
        assert!(db.markable_alerts().unwrap().is_empty(), "a marked alert loses its button");
        assert!(!db.mark_normal(7, now).unwrap());
        let got = &db.baseline_items(1, DIM_COUNTRY).unwrap()[0];
        assert_eq!((got.state, got.last_seen), (BASE_NORMAL, now + 10));
    }

    #[test]
    fn prune_forgets_old_items_but_keeps_normal_ones() {
        let db = Db::memory();
        let now = 100 * DAY;
        let old = |val: &str, state| BaselineItem { dim: DIM_ASN.into(), val: val.into(), first_seen: 0, last_seen: now - 20 * DAY, state, alerted: 0, alert_id: None };
        db.save_baseline_item(1, &old("AS1", BASE_LEARNED)).unwrap();
        db.save_baseline_item(1, &old("AS2", BASE_NORMAL)).unwrap();
        db.prune_baseline(now, 14).unwrap();
        let left: Vec<String> = db.baseline_items(1, DIM_ASN).unwrap().into_iter().map(|i| i.val).collect();
        assert_eq!(left, vec!["AS2".to_string()]);
    }

    #[test]
    fn new_remote_is_listed_from_the_cursor_only() {
        let (db, now) = seeded(3);
        let all = db.wan_remotes_since(0).unwrap();
        assert_eq!(all.len(), 1);
        let newest = db.newest_bucket().unwrap();
        assert!(newest <= now);
        // Nothing new after the newest bucket.
        assert!(db.wan_remotes_since(newest + 1).unwrap().is_empty());
    }
}
