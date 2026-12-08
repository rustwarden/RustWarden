//! Firewall > Schedules: block a program between set times on chosen days. The model and its timing live in
//! `crate::schedule`; `RustWarden::poll_schedules` applies them.

use super::row_in;
use crate::alertrules::{ALL_DAYS, DAY_NAMES, parse_minute};
use crate::app::RustWarden;
use crate::data::{Direction, Verdict};
use crate::schedule::{BlockSchedule, DAY_PRESETS, MAX_SCHEDULES};
use crate::theme;
use crate::widgets;
use egui::{Rect, Ui, pos2, vec2};

/// What a schedule blocks, as the editor offers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocks {
    Outgoing,
    Incoming,
    Both,
}

impl Blocks {
    const ALL: [Blocks; 3] = [Blocks::Outgoing, Blocks::Incoming, Blocks::Both];

    fn label(self) -> &'static str {
        match self {
            Blocks::Outgoing => "Outgoing",
            Blocks::Incoming => "Incoming",
            Blocks::Both => "Incoming and outgoing",
        }
    }

    fn directions(self) -> Vec<Direction> {
        match self {
            Blocks::Outgoing => vec![Direction::Out],
            Blocks::Incoming => vec![Direction::In],
            Blocks::Both => vec![Direction::In, Direction::Out],
        }
    }
}

/// The new-schedule form.
pub struct ScheduleDraft {
    /// The program's key on the Firewall tab; empty until one is picked.
    pub key: String,
    pub blocks: Blocks,
    pub from: String,
    pub to: String,
    pub days: u8,
    pub error: String,
}

impl Default for ScheduleDraft {
    fn default() -> Self {
        Self { key: String::new(), blocks: Blocks::Outgoing, from: "21:00".into(), to: "07:00".into(), days: DAY_PRESETS[2].1, error: String::new() }
    }
}

impl ScheduleDraft {
    /// The schedule this form describes for the program called `name`, or what is wrong with it.
    fn build(&self, id: u32, name: &str) -> Result<BlockSchedule, &'static str> {
        if self.key.is_empty() {
            return Err("Pick the program to block.");
        }
        let from = parse_minute(&self.from).ok_or("Enter the start time as HH:MM, such as 21:00.")?;
        let to = parse_minute(&self.to).ok_or("Enter the end time as HH:MM, such as 07:00.")?;
        if self.days & ALL_DAYS == 0 {
            return Err("Pick at least one day.");
        }
        Ok(BlockSchedule { id, key: self.key.clone(), name: name.to_owned(), directions: self.blocks.directions(), from, to, days: self.days & ALL_DAYS, ..BlockSchedule::default() })
    }
}

fn labelled(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.label(egui::RichText::new(label).font(theme::font(12.5)).color(theme::text_dim()));
        add(ui);
    });
}

/// A day chip that reads in both themes (the stock selected style puts light text on the accent fill).
fn day_chip(ui: &mut Ui, label: &str, on: bool, width: f32) -> bool {
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 30.0), egui::Sense::click());
    let (fill, stroke, text) = match (on, resp.hovered()) {
        (true, _) => (theme::accent_soft(), theme::accent().gamma_multiply(0.6), theme::accent_text()),
        (false, true) => (theme::nav_on(), theme::card_edge(), theme::text()),
        (false, false) => (theme::field(), theme::card_edge(), theme::text_dim()),
    };
    ui.painter().rect(rect, 6, fill, egui::Stroke::new(1.0, stroke), egui::StrokeKind::Inside);
    ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, label, theme::font(14.0), text);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

impl RustWarden {
    pub(crate) fn schedules_tab(&mut self, ui: &mut Ui) {
        let mut d = std::mem::take(&mut self.schedule_draft);
        let mut list = self.settings.block_schedules.clone();
        let (mut add, mut remove, mut toggled) = (false, None, None);
        let apps: Vec<(String, String, String, crate::data::AppIcon)> = self.protect.apps.iter().filter(|a| !a.locked).map(|a| (a.key.clone(), a.name.clone(), a.path.clone(), a.icon)).collect();
        let read_only = self.read_only_reason();
        egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            egui::Frame::NONE.inner_margin(egui::Margin::same(12)).show(ui, |ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 12.0);
                let edge = egui::Stroke::new(1.0, theme::card_edge());

                egui::Frame::NONE.fill(theme::accent_soft()).stroke(egui::Stroke::new(1.0, theme::accent().gamma_multiply(0.4))).corner_radius(8).inner_margin(egui::Margin::symmetric(14, 12)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_top(|ui| {
                        let (icon, _) = ui.allocate_exact_size(vec2(18.0, 18.0), egui::Sense::hover());
                        crate::icons::paint(ui.painter(), crate::icons::Icon::Info, icon, theme::accent_text());
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(
                                    "A schedule blocks a program between set times on the days you pick, such as games on school nights, and allows it again when the time is up. It only lifts the blocks it made: a direction you had already blocked stays blocked. Schedules run while RustWarden is open (it can sit in the tray); a window that starts on one day and ends earlier the next morning belongs to the day it starts.",
                                )
                                .font(theme::font(14.0))
                                .color(theme::text()),
                            )
                            .wrap(),
                        );
                    });
                });
                if let Some(why) = &read_only {
                    ui.colored_label(theme::orange(), format!("Schedules are paused: {why}."));
                }

                egui::Frame::NONE.fill(theme::card()).stroke(edge).corner_radius(8).inner_margin(egui::Margin::same(14)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(egui::RichText::new("New schedule").font(theme::bold(15.0)).color(theme::text()));
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        labelled(ui, "Program", |ui| {
                            let name = apps.iter().find(|a| a.0 == d.key).map_or("Pick a program", |a| a.1.as_str());
                            let shown = crate::util::fit_text(ui.painter(), name, &theme::font(14.0), 190.0);
                            let resp = widgets::pill_button(ui, None, &shown, true, 220.0);
                            egui::Popup::menu(&resp).width(300.0).show(|ui| {
                                ui.set_max_height(340.0);
                                egui::ScrollArea::vertical().show(ui, |ui| {
                                    for (key, name, path, icon) in &apps {
                                        if widgets::check_item_icon(ui, d.key == *key, name, Some((*icon, path))).clicked() {
                                            d.key = key.clone();
                                            ui.close();
                                        }
                                    }
                                });
                            });
                        });
                        labelled(ui, "Block", |ui| {
                            widgets::dropdown(ui, None, &mut d.blocks, &Blocks::ALL, |b| b.label().into(), 200.0);
                        });
                        labelled(ui, "From", |ui| {
                            ui.add(egui::TextEdit::singleline(&mut d.from).font(theme::font(14.0)).margin(egui::Margin::symmetric(10, 8)).desired_width(56.0));
                        });
                        labelled(ui, "To", |ui| {
                            ui.add(egui::TextEdit::singleline(&mut d.to).font(theme::font(14.0)).margin(egui::Margin::symmetric(10, 8)).desired_width(56.0));
                        });
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        for (i, name) in DAY_NAMES.iter().enumerate() {
                            if day_chip(ui, name, d.days & (1 << i) != 0, 56.0) {
                                d.days ^= 1 << i;
                            }
                        }
                        ui.add_space(8.0);
                        for (label, days) in DAY_PRESETS {
                            let w = ui.painter().layout_no_wrap(label.to_owned(), theme::font(14.0), theme::text()).size().x + 24.0;
                            if day_chip(ui, label, d.days & ALL_DAYS == days, w) {
                                d.days = days;
                            }
                        }
                    });
                    if !d.error.is_empty() {
                        ui.colored_label(theme::red(), &d.error);
                    }
                    if widgets::pill_button(ui, None, "Add schedule", false, 120.0).clicked() {
                        add = true;
                    }
                });

                egui::Frame::NONE.fill(theme::card()).stroke(edge).corner_radius(8).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    let w = ui.available_width();
                    if list.is_empty() {
                        let (r, _) = ui.allocate_exact_size(vec2(w, 64.0), egui::Sense::hover());
                        ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, "No schedules yet.", theme::font(14.5), theme::text_dim());
                    }
                    for (i, s) in list.iter().enumerate() {
                        let (r, resp) = ui.allocate_exact_size(vec2(w, 56.0), egui::Sense::hover());
                        let p = ui.painter();
                        if resp.hovered() {
                            p.rect_filled(r, 0, theme::row_hover());
                        }
                        if i > 0 {
                            p.hline(r.x_range(), r.top(), egui::Stroke::new(1.0, theme::border().gamma_multiply(0.5)));
                        }
                        let color = if s.enabled { theme::text() } else { theme::text_dim() };
                        let text_w = (w - 76.0 - 250.0).max(80.0);
                        widgets::text_fit(p, pos2(r.left() + 76.0, r.top() + 18.0), egui::Align2::LEFT_CENTER, &s.name, theme::bold(14.5), color, text_w);
                        widgets::text_fit(p, pos2(r.left() + 76.0, r.top() + 38.0), egui::Align2::LEFT_CENTER, &s.describe(), theme::font(13.5), theme::text_dim(), text_w);
                        if s.active && s.enabled {
                            p.text(pos2(r.right() - 120.0, r.center().y), egui::Align2::RIGHT_CENTER, "Blocking now", theme::font(13.5), theme::orange());
                        }
                        let mut on = s.enabled;
                        if row_in(ui, Rect::from_min_size(pos2(r.left() + 16.0, r.center().y - 12.0), vec2(44.0, 24.0)), |ui| widgets::small_toggle(ui, &mut on)).clicked() {
                            toggled = Some((i, on));
                        }
                        let btn = Rect::from_min_max(pos2(r.right() - 108.0, r.top()), pos2(r.right() - 14.0, r.bottom()));
                        ui.scope_builder(egui::UiBuilder::new().max_rect(btn).layout(egui::Layout::right_to_left(egui::Align::Center)), |ui| {
                            if widgets::pill_button(ui, None, "Remove", false, 0.0).clicked() {
                                remove = Some(i);
                            }
                        });
                    }
                });
            });
        });

        let mut changed = false;
        if add {
            if list.len() >= MAX_SCHEDULES {
                d.error = format!("At most {MAX_SCHEDULES} schedules.");
            } else {
                let name = apps.iter().find(|a| a.0 == d.key).map(|a| a.1.clone()).unwrap_or_default();
                match d.build(list.iter().map(|s| s.id).max().unwrap_or(0) + 1, &name) {
                    Ok(s) => {
                        self.notify(&format!("Scheduled: {} ({})", s.name, s.describe()));
                        d = ScheduleDraft { blocks: d.blocks, from: d.from, to: d.to, days: d.days, ..ScheduleDraft::default() };
                        list.push(s);
                        changed = true;
                    }
                    Err(e) => d.error = e.into(),
                }
            }
        }
        // Switching one off lets `poll_schedules` lift its block (it sees the schedule end).
        if let Some((i, on)) = toggled {
            list[i].enabled = on;
            changed = true;
        }
        let mut lift = Vec::new();
        if let Some(i) = remove {
            let gone = list.remove(i);
            if gone.active {
                lift = gone.applied.iter().map(|d| (gone.key.clone(), *d)).collect();
            }
            changed = true;
        }
        self.schedule_draft = d;
        if changed {
            self.settings.block_schedules = list;
            if let Err(e) = self.settings.save() {
                self.notify(&format!("Couldn't save settings: {e}"));
            }
        }
        // A schedule removed while it was blocking gives back what it blocked.
        for (key, direction) in lift {
            self.set_verdict(&key, direction, Verdict::Allowed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_form_needs_a_program_times_and_a_day() {
        let mut d = ScheduleDraft::default();
        assert!(d.build(1, "Game").is_err(), "no program picked");
        d.key = "c:\\games\\game.exe".into();
        let s = d.build(7, "Game").unwrap();
        assert_eq!((s.id, s.name.as_str(), s.from, s.to, s.directions.clone()), (7, "Game", 21 * 60, 7 * 60, vec![Direction::Out]));
        d.blocks = Blocks::Both;
        assert_eq!(d.build(1, "Game").unwrap().directions, vec![Direction::In, Direction::Out]);
        d.from = "25:00".into();
        assert!(d.build(1, "Game").is_err());
        d.from = "21:00".into();
        d.days = 0;
        assert!(d.build(1, "Game").is_err());
    }
}
