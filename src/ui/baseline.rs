//! Alerts > Baseline: what the behaviour baseline knows about each program, with the program list at the left and one
//! program's volume, hours, countries, domains and networks at the right. Read on a worker, and only while this tab
//! is drawn.

use super::fluent::group;
use crate::app::{Confirm, ConfirmAction, Dialog, RustWarden, Tab};
use crate::data::{BaselineAction, BaselineApp, BaselineDetail, BaselineEntry, BaselineKind, BaselineMark, BaselineOverview, BaselinePower};
use crate::theme;
use crate::util::{AsyncMemo, fmt_size};
use crate::{icons, widgets};
use egui::{Align, Align2, Layout, Panel, Rect, RichText, Sense, Stroke, StrokeKind, Ui, pos2, vec2};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

/// How often the open tab reads again; the baseline itself only changes once a minute.
const TTL: Duration = Duration::from_secs(60);
const ROW_H: f32 = 56.0;
/// Entries a section shows before "Show all".
const SHOWN: usize = 8;

type Overview = Arc<Result<BaselineOverview, String>>;
type Detail = Arc<Result<Option<BaselineDetail>, String>>;

pub struct BaselineUi {
    overview: AsyncMemo<u64, Overview>,
    detail: AsyncMemo<(i64, u64), Detail>,
    /// The last answers, drawn while a newer read is on its way.
    last_overview: Option<Overview>,
    last_detail: Option<(i64, Detail)>,
    /// Moved on to read again at once (after a change).
    pub generation: u64,
    selected: Option<i64>,
    /// A program (key or name) to select once the list is in: set by the "View baseline" shortcuts.
    pub focus: Option<String>,
    search: String,
    sort: usize,
    /// Sections showing every entry.
    expanded: HashSet<&'static str>,
}

impl BaselineUi {
    pub fn new(ctx: egui::Context) -> Self {
        Self {
            overview: AsyncMemo::new(ctx.clone()),
            detail: AsyncMemo::new(ctx),
            last_overview: None,
            last_detail: None,
            generation: 0,
            selected: None,
            focus: None,
            search: String::new(),
            sort: 0,
            expanded: HashSet::new(),
        }
    }
}

/// "Learning, 3 days left" or "Active".
fn status_text(app: &BaselineApp) -> String {
    match app.learning_days_left {
        Some(1) => "Learning, 1 day left".into(),
        Some(n) => format!("Learning, {n} days left"),
        None => "Active".into(),
    }
}

/// The list in the order picked (0 flagged first, 1 by name, 2 most data today), narrowed to the search.
fn sorted<'a>(apps: &'a [BaselineApp], search: &str, sort: usize) -> Vec<&'a BaselineApp> {
    let q = search.trim().to_lowercase();
    let mut out: Vec<&BaselineApp> = apps.iter().filter(|a| q.is_empty() || a.name.to_lowercase().contains(&q) || a.key.contains(&q)).collect();
    let name = |a: &BaselineApp| a.name.to_lowercase();
    match sort {
        1 => out.sort_by_cached_key(|a| name(a)),
        2 => out.sort_by(|a, b| b.today.total_cmp(&a.today).then_with(|| name(a).cmp(&name(b)))),
        _ => out.sort_by(|a, b| b.flagged.cmp(&a.flagged).then_with(|| b.today.total_cmp(&a.today)).then_with(|| name(a).cmp(&name(b)))),
    }
    out
}

impl RustWarden {
    /// Shows the baseline of the program with this key or name.
    pub(crate) fn open_baseline(&mut self, program: &str) {
        self.tab = Tab::Baseline;
        self.baseline.focus = Some(program.to_owned());
    }

    pub(crate) fn baseline_tab(&mut self, ui: &mut Ui) {
        let generation = self.baseline.generation;
        let backend = self.backend.clone();
        if let Some(v) = self.baseline.overview.get(generation, TTL, move || Arc::new(backend.baseline_overview())) {
            self.baseline.last_overview = Some(v.clone());
        }
        let Some(overview) = self.baseline.last_overview.clone() else {
            ui.centered_and_justified(|ui| ui.label(RichText::new("Reading the baseline…").color(theme::text_dim())));
            return;
        };
        let overview = match overview.as_ref() {
            Ok(o) => o,
            Err(e) => {
                ui.centered_and_justified(|ui| ui.label(RichText::new(format!("The baseline couldn't be read: {e}")).color(theme::text_dim())));
                return;
            }
        };

        if let Some(wanted) = self.baseline.focus.take() {
            match overview.apps.iter().find(|a| a.key.eq_ignore_ascii_case(&wanted) || a.name == wanted) {
                Some(a) => {
                    self.baseline.selected = Some(a.id);
                    self.baseline.search.clear();
                }
                None => self.notify("There's no baseline for that program yet"),
            }
        }

        self.baseline_banner(ui, overview.power);
        if overview.apps.is_empty() {
            ui.centered_and_justified(|ui| ui.label(RichText::new("Nothing learned yet. Programs appear here once the baseline has seen their internet traffic.").color(theme::text_dim())));
            return;
        }

        let rows = sorted(&overview.apps, &self.baseline.search, self.baseline.sort);
        if !self.baseline.selected.is_some_and(|id| overview.apps.iter().any(|a| a.id == id)) {
            self.baseline.selected = rows.first().map(|a| a.id);
        }
        let selected = self.baseline.selected;
        let mut pick = None;
        let frame = egui::Frame::NONE.inner_margin(egui::Margin { left: 12, right: 6, top: 12, bottom: 12 });
        Panel::left("baseline_list").exact_size(360.0).resizable(false).frame(frame).show(ui, |ui| {
            widgets::search_box(ui, &mut self.baseline.search, ui.available_width());
            ui.add_space(8.0);
            widgets::segmented_text(ui, &mut self.baseline.sort, &["Flagged", "Name", "Today"]);
            ui.add_space(8.0);
            if rows.is_empty() {
                ui.label(RichText::new("No program matches.").color(theme::text_dim()));
            }
            egui::ScrollArea::vertical().auto_shrink(false).show_rows(ui, ROW_H, rows.len(), |ui, range| {
                for app in &rows[range] {
                    if program_row(ui, app, selected == Some(app.id)) {
                        pick = Some(app.id);
                    }
                }
            });
        });
        if pick.is_some() {
            self.baseline.selected = pick;
            self.baseline.expanded.clear();
        }

        let Some(id) = self.baseline.selected else { return };
        let backend = self.backend.clone();
        if let Some(v) = self.baseline.detail.get((id, generation), TTL, move || Arc::new(backend.baseline_detail(id))) {
            self.baseline.last_detail = Some((id, v.clone()));
        }
        let Some(detail) = self.baseline.last_detail.as_ref().filter(|(i, _)| *i == id).map(|(_, d)| d.clone()) else {
            ui.centered_and_justified(|ui| ui.label(RichText::new("Reading…").color(theme::text_dim())));
            return;
        };
        match detail.as_ref() {
            Ok(Some(d)) => self.baseline_program(ui, d),
            Ok(None) => {
                ui.centered_and_justified(|ui| ui.label(RichText::new("This program is no longer listed.").color(theme::text_dim())));
            }
            Err(e) => {
                ui.centered_and_justified(|ui| ui.label(RichText::new(format!("Couldn't read this program's baseline: {e}")).color(theme::text_dim())));
            }
        }
    }

    /// Says so when the baseline isn't running.
    fn baseline_banner(&mut self, ui: &mut Ui, power: BaselinePower) {
        let text = match power {
            BaselinePower::On if self.caps.live && !self.caps.elevated => "The baseline needs administrator rights to learn.".to_owned(),
            BaselinePower::On => return,
            BaselinePower::Off { forgets_in_days: 0 } => {
                "The behaviour baseline is off. It has been off for over 30 days, so it starts over when switched on (what you marked as normal stays).".to_owned()
            }
            BaselinePower::Off { forgets_in_days: n } => format!("The behaviour baseline is off. What it learned is kept for {n} more day{}.", if n == 1 { "" } else { "s" }),
            BaselinePower::Never => "The behaviour baseline is off. Switch it on to learn what is normal for each program.".to_owned(),
        };
        let mut open = false;
        egui::Frame::NONE.inner_margin(egui::Margin { left: 12, right: 12, top: 12, bottom: 0 }).show(ui, |ui| {
            egui::Frame::NONE.fill(theme::accent_soft()).corner_radius(6).inner_margin(egui::Margin::symmetric(14, 8)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(text).color(theme::text()));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| open = ui.button("Open settings").clicked());
                });
            });
        });
        if open {
            self.open_settings();
            if matches!(self.dialog, Some(Dialog::Settings(_))) {
                // Settings > Alerts > Options.
                (self.settings_section, self.settings_tab) = (Some(4), 1);
            }
        }
    }

    fn baseline_program(&mut self, ui: &mut Ui, d: &BaselineDetail) {
        let mut act = None;
        let mut reset = false;
        let expanded = &mut self.baseline.expanded;
        egui::ScrollArea::vertical().id_salt(("baseline_detail", d.app.id)).auto_shrink(false).show(ui, |ui| {
            egui::Frame::NONE.inner_margin(egui::Margin { left: 6, right: 14, top: 12, bottom: 12 }).show(ui, |ui| {
                super::fluent::style(ui);
                ui.spacing_mut().item_spacing.y = 12.0;
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(vec2(32.0, 32.0), Sense::hover());
                    icons::app_icon_for(ui.painter(), d.app.icon, &d.app.path, r);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new(&d.app.name).font(theme::bold(18.0)).color(theme::text()));
                        ui.label(RichText::new(status_text(&d.app)).font(theme::font(13.0)).color(theme::text_dim()));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| reset = ui.button("Reset this program…").clicked());
                });

                group(ui, "Daily volume", |c| {
                    c.block(|ui| volume_chart(ui, d));
                });
                group(ui, "Active hours", |c| {
                    c.block(|ui| hour_strip(ui, d));
                });
                for (title, kinds) in [
                    ("Countries", &[BaselineKind::Country][..]),
                    ("Domains", &[BaselineKind::Domain][..]),
                    ("Networks", &[BaselineKind::Network][..]),
                    ("Unusual times and days", &[BaselineKind::Hour, BaselineKind::Volume][..]),
                ] {
                    let entries: Vec<&BaselineEntry> = d.entries.iter().filter(|e| kinds.contains(&e.kind)).collect();
                    if entries.is_empty() {
                        continue;
                    }
                    let all = expanded.contains(title);
                    group(ui, &format!("{title} ({})", entries.len()), |c| {
                        for e in entries.iter().take(if all { entries.len() } else { SHOWN }) {
                            c.block(|ui| entry_row(ui, d.app.id, e, &mut act));
                        }
                        if entries.len() > SHOWN {
                            c.block(|ui| {
                                let label = if all { "Show fewer".to_owned() } else { format!("Show all {}", entries.len()) };
                                if ui.link(label).clicked() && !expanded.remove(title) {
                                    expanded.insert(title);
                                }
                            });
                        }
                    });
                }
                if d.entries.is_empty() {
                    ui.label(RichText::new("No countries, domains or networks recorded for this program yet.").color(theme::text_dim()));
                }
            });
        });
        if reset {
            self.dialog = Some(Dialog::Confirm(Confirm {
                title: format!("Reset the baseline of {}?", d.app.name),
                body: "Forgets what has been learned about this program, including what you marked as normal, and starts its learning period again. Alerts and traffic history are kept.".into(),
                yes: "Reset this program".into(),
                action: ConfirmAction::ResetProgramBaseline { app: d.app.id },
            }));
        }
        if let Some((action, done)) = act {
            self.run_bg(move |b| b.baseline_act(&action).map(|()| done));
        }
    }
}

/// One program in the list; true when clicked.
fn program_row(ui: &mut Ui, app: &BaselineApp, selected: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), ROW_H), Sense::click());
    let p = ui.painter();
    let inner = rect.shrink2(vec2(0.0, 2.0));
    if selected || resp.hovered() {
        p.rect_filled(inner, 6, if selected { theme::nav_on() } else { theme::nav_on().gamma_multiply(0.6) });
    }
    if selected {
        p.rect_filled(Rect::from_center_size(inner.left_center() + vec2(1.5, 0.0), vec2(3.0, 18.0)), 2, theme::accent());
    }
    icons::app_icon_for(p, app.icon, &app.path, Rect::from_center_size(pos2(rect.left() + 24.0, rect.center().y), vec2(24.0, 24.0)));
    let mut right = rect.right() - 10.0;
    if app.flagged > 0 {
        let g = p.layout_no_wrap(app.flagged.to_string(), theme::bold(12.0), theme::WHITE);
        let pill = Rect::from_min_size(pos2(right - g.size().x - 14.0, rect.top() + 10.0), vec2(g.size().x + 14.0, 18.0));
        p.rect_filled(pill, 9, theme::red());
        p.galley(pill.center() - g.size() / 2.0, g, theme::WHITE);
        right = pill.left() - 8.0;
    }
    let left = rect.left() + 44.0;
    widgets::text_fit(p, pos2(left, rect.top() + 19.0), Align2::LEFT_CENTER, &app.name, theme::font(14.5), theme::text(), (right - left).max(0.0));
    let sub = if app.enough_history && app.learning_days_left.is_none() { format!("Active · usually {} a day", fmt_size(app.usual_day)) } else { status_text(app) };
    widgets::text_fit(p, pos2(left, rect.top() + 37.0), Align2::LEFT_CENTER, &sub, theme::font(12.0), theme::text_dim(), (rect.right() - 10.0 - left).max(0.0));
    // Today's data against the level that raises an alert.
    if app.enough_history && app.limit > 0.0 {
        let track = Rect::from_min_max(pos2(left, rect.bottom() - 8.0), pos2(rect.right() - 10.0, rect.bottom() - 5.0));
        p.rect_filled(track, 1, theme::track());
        let share = (app.today / app.limit).clamp(0.0, 1.0) as f32;
        let color = if app.today > app.limit { theme::red() } else { theme::chart_line() };
        p.rect_filled(Rect::from_min_size(track.min, vec2(track.width() * share, track.height())), 1, color);
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

/// A bar a day, today's last, with the alert level across them.
fn volume_chart(ui: &mut Ui, d: &BaselineDetail) {
    let app = &d.app;
    let summary = if app.enough_history {
        format!("Usually {} a day · alerts above {} · today {}", fmt_size(app.usual_day), fmt_size(app.limit), fmt_size(app.today))
    } else {
        format!("Today {}. Volume is judged once there are two days of history.", fmt_size(app.today))
    };
    ui.label(RichText::new(summary).font(theme::font(13.0)).color(theme::text_dim()));
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 110.0), Sense::hover());
    let p = ui.painter();
    let n = d.daily.len().max(1);
    let top = d.daily.iter().copied().fold(if app.enough_history { app.limit } else { 0.0 }, f64::max).max(1.0);
    let slot = rect.width() / n as f32;
    let height = |v: f64| (v / top) as f32 * (rect.height() - 4.0);
    let hovered = resp.hover_pos().map(|h| (((h.x - rect.left()) / slot) as usize).min(n - 1));
    for (i, &v) in d.daily.iter().enumerate() {
        let today = i + 1 == d.daily.len();
        let color = if app.enough_history && today && v > app.limit {
            theme::red()
        } else if today {
            theme::accent()
        } else {
            theme::chart_line().gamma_multiply(if hovered == Some(i) { 1.0 } else { 0.65 })
        };
        let x = rect.left() + slot * i as f32;
        let bar = Rect::from_min_max(pos2(x + (slot * 0.15).min(3.0), rect.bottom() - height(v).max(if v > 0.0 { 1.5 } else { 0.0 })), pos2(x + slot - (slot * 0.15).min(3.0), rect.bottom()));
        p.rect_filled(bar, 2, color);
    }
    p.hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, theme::border()));
    if app.enough_history {
        let y = rect.bottom() - height(app.limit);
        for shape in egui::Shape::dashed_line(&[pos2(rect.left(), y), pos2(rect.right(), y)], Stroke::new(1.0, theme::orange()), 6.0, 4.0) {
            p.add(shape);
        }
    }
    if let Some(i) = hovered {
        let ago = d.daily.len() - 1 - i;
        let when = match ago {
            0 => "Today".to_owned(),
            1 => "Yesterday".to_owned(),
            n => format!("{n} days ago"),
        };
        resp.on_hover_text_at_pointer(format!("{when}: {}", fmt_size(d.daily[i])));
    }
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{} days ago", d.daily.len().saturating_sub(1))).font(theme::font(12.0)).color(theme::text_dim()));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| ui.label(RichText::new("Today").font(theme::font(12.0)).color(theme::text_dim())));
    });
}

/// A block per hour of the day, stronger the more days the program was busy in it.
fn hour_strip(ui: &mut Ui, d: &BaselineDetail) {
    ui.label(
        RichText::new(format!("Over the last {} days. Stronger blocks were active on more days; an outlined hour is one where activity raises an alert.", d.days_seen))
            .font(theme::font(13.0))
            .color(theme::text_dim()),
    );
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 46.0), Sense::hover());
    let p = ui.painter();
    let slot = rect.width() / 24.0;
    let mut tip = None;
    for (hour, &days) in d.active_days.iter().enumerate() {
        let cell = Rect::from_min_size(pos2(rect.left() + slot * hour as f32 + 1.0, rect.top()), vec2(slot - 2.0, 28.0));
        if crate::live::baseline::unusual_hour(days, d.days_seen) {
            p.rect_stroke(cell, 3, Stroke::new(1.0, theme::border()), StrokeKind::Inside);
        } else {
            let share = (days as f32 / d.days_seen.max(1) as f32).clamp(0.0, 1.0);
            p.rect_filled(cell, 3, theme::chart_line().gamma_multiply(0.3 + 0.7 * share));
        }
        if hour % 6 == 0 {
            p.text(pos2(cell.left(), rect.bottom() - 7.0), Align2::LEFT_CENTER, format!("{hour:02}:00"), theme::font(12.0), theme::text_dim());
        }
        if resp.hover_pos().is_some_and(|h| h.x >= cell.left() - 1.0 && h.x < cell.right() + 1.0) {
            tip = Some(format!("{hour:02}:00: active on {days} of {} days", d.days_seen));
        }
    }
    if let Some(tip) = tip {
        resp.on_hover_text_at_pointer(tip);
    }
}

/// One learned value with its state, dates and actions. `act` receives the click and the message for when it is done.
fn entry_row(ui: &mut Ui, app: i64, e: &BaselineEntry, act: &mut Option<(BaselineAction, String)>) {
    ui.horizontal(|ui| {
        ui.set_height(30.0);
        if let Some(country) = e.country {
            let (r, _) = ui.allocate_exact_size(vec2(22.0, 15.0), Sense::hover());
            icons::flag(ui.painter(), country, r);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let value = || e.value.clone();
            if ui.button("Forget").on_hover_text("The next time it is seen, it counts as new").clicked() {
                *act = Some((BaselineAction::Forget { app, kind: e.kind, value: value() }, format!("Forgot {}", e.label)));
            }
            if e.mark == BaselineMark::Flagged && ui.button("Mark as normal").clicked() {
                *act = Some((BaselineAction::MarkNormal { app, kind: e.kind, value: value() }, format!("{} marked as normal", e.label)));
            }
            ui.add_space(4.0);
            let (text, color) = match e.mark {
                BaselineMark::Usual => ("usual", theme::text_dim()),
                BaselineMark::Flagged => ("flagged", theme::orange()),
                BaselineMark::Normal => ("marked normal", theme::green()),
            };
            ui.label(RichText::new(text).font(theme::bold(12.0)).color(color));
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.add(egui::Label::new(RichText::new(&e.label).font(theme::font(14.0)).color(theme::text())).truncate());
                    let dates = format!("First seen {} · last {}", crate::clock::fmt_date(e.first_seen), crate::clock::fmt_date(e.last_seen));
                    ui.add(egui::Label::new(RichText::new(dates).font(theme::font(12.0)).color(theme::text_dim())).truncate());
                });
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(id: i64, name: &str, flagged: usize, today: f64) -> BaselineApp {
        BaselineApp { id, key: name.to_lowercase(), name: name.into(), flagged, today, ..Default::default() }
    }

    #[test]
    fn list_sorts_and_searches() {
        let apps = [app(1, "beta", 0, 5.0), app(2, "Alpha", 0, 1.0), app(3, "gamma", 2, 0.0)];
        let ids = |search: &str, sort| sorted(&apps, search, sort).iter().map(|a| a.id).collect::<Vec<_>>();
        assert_eq!(ids("", 0), [3, 1, 2], "flagged first, then today's data");
        assert_eq!(ids("", 1), [2, 1, 3]);
        assert_eq!(ids("", 2), [1, 2, 3]);
        assert_eq!(ids(" ALP", 1), [2]);
    }

    #[test]
    fn status_counts_days_left() {
        assert_eq!(status_text(&BaselineApp::default()), "Active");
        assert_eq!(status_text(&BaselineApp { learning_days_left: Some(1), ..Default::default() }), "Learning, 1 day left");
        assert_eq!(status_text(&BaselineApp { learning_days_left: Some(3), ..Default::default() }), "Learning, 3 days left");
    }
}
