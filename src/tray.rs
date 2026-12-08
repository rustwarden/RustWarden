//! System tray icon.
//!
//! Icon clicks arrive on the tray's own callback; they are forwarded over a channel
//! and wake the UI, which handles them in `RustWarden::poll_tray`.

#[cfg(not(windows))]
use crate::data::{AUTO_ALLOW_FOR, FirewallMode, PROMPT_FOR, auto_allow_label, prompt_for_label};
#[cfg(not(windows))]
use crate::settings::Theme;
#[cfg(not(windows))]
use crate::ui::TrayAct;
use std::sync::mpsc::{Receiver, channel};
use tray_icon::{Icon, TrayIconBuilder};
#[cfg(windows)]
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconEvent};

#[cfg_attr(not(windows), allow(dead_code))]
pub enum TrayCmd {
    Toggle,
    /// Right click: the cursor in physical pixels, where the styled menu opens.
    Menu(f32, f32),
    /// A pick from the tray's native menu (Linux, where the icon has no click events and the menu is the desktop's).
    #[cfg_attr(windows, allow(dead_code))]
    Act(crate::ui::TrayAct),
}

#[cfg(windows)]
pub struct Tray {
    icon: TrayIcon,
    badged: bool,
    pub rx: Receiver<TrayCmd>,
}

/// The tray icon at the size Windows will actually show it (16 px at 100% scaling), so we do the
/// downscale ourselves with a proper filter instead of leaving it to the shell, plus an optional red unread dot.
fn icon(badge: bool) -> Icon {
    #[cfg(windows)]
    let size = {
        use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSMICON};
        (unsafe { GetSystemMetrics(SM_CXSMICON) }).clamp(16, 64) as u32
    };
    #[cfg(not(windows))]
    let size = 22u32;
    let (rgba, w, h) = crate::util::small_icon_rgba();
    let mut small = crate::util::downscale_rgba(&rgba, w, h, size);
    if badge {
        crate::util::paint_dot(&mut small, size, [0xe5, 0x39, 0x35]);
    }
    Icon::from_rgba(small, size, size).expect("icon RGBA buffer")
}

#[cfg(windows)]
impl Tray {
    pub fn new(ctx: &egui::Context) -> Result<Self, String> {
        let (tx, rx) = channel();
        let ctx2 = ctx.clone();
        // No native menu: Windows can't style one, so right click opens our own popup (`ui::tray_menu`).
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
            if let TrayIconEvent::Click { button, button_state: MouseButtonState::Up, position, .. } = e {
                match button {
                    MouseButton::Left => _ = tx.send(TrayCmd::Toggle),
                    MouseButton::Right => _ = tx.send(TrayCmd::Menu(position.x as f32, position.y as f32)),
                    _ => return,
                }
                // A minimised window runs no ui pass, only `App::logic`; ask for one so the click is handled now.
                ctx2.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
                ctx2.request_repaint();
            }
        }));

        let tray = TrayIconBuilder::new().with_tooltip("RustWarden").with_icon(icon(false)).build().map_err(|e| e.to_string())?;
        Ok(Self { icon: tray, badged: false, rx })
    }

    /// Shows or hides the red "something to look at" dot on the tray icon.
    pub fn set_badge(&mut self, on: bool) {
        if on != self.badged {
            self.badged = on;
            let _ = self.icon.set_icon(Some(icon(on)));
        }
    }
}

/// What the Linux tray menu shows as chosen or offers, as in the Windows menu.
#[cfg(not(windows))]
#[derive(Clone, Debug, PartialEq)]
pub struct MenuState {
    /// `None` follows the desktop.
    pub theme: Option<Theme>,
    /// `None` while the firewall is disabled.
    pub mode: Option<FirewallMode>,
    pub modes: [bool; 3],
    pub prompt_minutes: u32,
    /// Whether "Auto-allow new" is running.
    pub auto_allow: bool,
    pub snoozed: bool,
    pub live: bool,
    /// Whether "Block an app by clicking it" can be offered.
    pub picker: bool,
}

#[cfg(not(windows))]
fn checked(s: &MenuState, act: TrayAct) -> bool {
    match act {
        TrayAct::Theme(theme) => s.theme == theme,
        TrayAct::Snooze => s.snoozed,
        TrayAct::Mode(mode) => s.mode == Some(mode),
        TrayAct::Disable => s.mode.is_none(),
        TrayAct::PromptFor(minutes) => s.prompt_minutes == minutes,
        TrayAct::AutoAllow(minutes) => minutes == 0 && !s.auto_allow,
        _ => false,
    }
}

#[cfg(not(windows))]
fn enabled(s: &MenuState, act: TrayAct) -> bool {
    match act {
        TrayAct::Snooze => s.live,
        TrayAct::PickApp => s.picker,
        // Greyed outside Prompt: there is nothing to allow.
        TrayAct::AutoAllow(_) => s.mode == Some(FirewallMode::AskToConnect),
        TrayAct::Mode(mode) => FirewallMode::ALL.iter().zip(s.modes).any(|(m, on)| *m == mode && on),
        _ => true,
    }
}

#[cfg(not(windows))]
enum Update {
    Badge(bool),
    Menu(MenuState),
}

/// The tray on Linux: the desktop shows its own menu (StatusNotifier / AppIndicator), and the icon library needs a GTK
/// event loop, which winit doesn't run, so the icon lives on a thread of its own.
#[cfg(not(windows))]
pub struct Tray {
    updates: std::sync::mpsc::Sender<Update>,
    badged: bool,
    /// The menu state last sent; forgotten after a pick, so the ticks are set again even when nothing changed.
    shown: Option<MenuState>,
    pub rx: Receiver<TrayCmd>,
}

/// Builds the menu. Returns it with every entry's id and action, the entries that carry a tick, and the picker's.
#[cfg(not(windows))]
#[allow(clippy::type_complexity)]
fn build_menu() -> (tray_icon::menu::Menu, Vec<(tray_icon::menu::MenuId, TrayAct)>, Vec<(tray_icon::menu::CheckMenuItem, TrayAct)>, tray_icon::menu::MenuItem) {
    use tray_icon::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
    let menu = Menu::new();
    let (mut ids, mut ticks) = (Vec::new(), Vec::new());
    let mut item = |to: Option<&Submenu>, label: &str, act: TrayAct| {
        let entry = MenuItem::new(label, true, None);
        let _ = to.map_or_else(|| menu.append(&entry), |s| s.append(&entry));
        ids.push((entry.id().clone(), act));
    };
    item(None, "Show or hide RustWarden", TrayAct::Toggle);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let theme = Submenu::new("Theme", true);
    let _ = menu.append(&theme);
    item(None, "Alerts", TrayAct::Alerts);
    item(None, "Settings...", TrayAct::Settings);
    // Greyed until the GNOME extension answers: it does the picking.
    let pick = MenuItem::new("Block an app by clicking it", false, None);
    let _ = menu.append(&pick);
    ids.push((pick.id().clone(), TrayAct::PickApp));
    let mut tick = |to: Option<&Submenu>, label: &str, act: TrayAct| {
        let entry = CheckMenuItem::new(label, true, false, None);
        let _ = to.map_or_else(|| menu.append(&entry), |s| s.append(&entry));
        ticks.push((entry, act));
    };
    for t in [None, Some(Theme::Light), Some(Theme::Dark)] {
        tick(Some(&theme), t.map_or("System", Theme::label), TrayAct::Theme(t));
    }
    tick(None, "Snooze alerts for an hour", TrayAct::Snooze);
    let firewall = Submenu::new("Firewall", true);
    let _ = menu.append(&firewall);
    for mode in FirewallMode::ALL {
        tick(Some(&firewall), mode.label(), TrayAct::Mode(mode));
    }
    tick(Some(&firewall), "Disable", TrayAct::Disable);
    let prompt = Submenu::new("Prompt for", true);
    let _ = menu.append(&prompt);
    for minutes in PROMPT_FOR {
        tick(Some(&prompt), &prompt_for_label(minutes), TrayAct::PromptFor(minutes));
    }
    let auto = Submenu::new("Auto-allow new", true);
    let _ = menu.append(&auto);
    for minutes in AUTO_ALLOW_FOR {
        tick(Some(&auto), &auto_allow_label(minutes), TrayAct::AutoAllow(minutes));
    }
    let _ = menu.append(&PredefinedMenuItem::separator());
    for (label, act) in [("Restart", TrayAct::Restart), ("Exit", TrayAct::Exit)] {
        let entry = MenuItem::new(label, true, None);
        let _ = menu.append(&entry);
        ids.push((entry.id().clone(), act));
    }
    ids.extend(ticks.iter().map(|(entry, act)| (entry.id().clone(), *act)));
    (menu, ids, ticks, pick)
}

#[cfg(not(windows))]
impl Tray {
    pub fn new(ctx: &egui::Context) -> Result<Self, String> {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use tray_icon::menu::MenuEvent;
        let (tx, rx) = channel();
        let (updates, incoming) = channel::<Update>();
        let (ready_tx, ready_rx) = channel::<Result<(), String>>();
        let ctx = ctx.clone();
        std::thread::Builder::new()
            .name("tray".into())
            .spawn(move || {
                if let Err(e) = gtk::init() {
                    let _ = ready_tx.send(Err(format!("GTK didn't start: {e}")));
                    return;
                }
                let (menu, ids, ticks, pick) = build_menu();
                // Ticking an entry from here must not read as the user picking it.
                let ticking = std::sync::Arc::new(AtomicBool::new(false));
                let quiet = ticking.clone();
                MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
                    if !quiet.load(Ordering::SeqCst)
                        && let Some((_, act)) = ids.iter().find(|(id, _)| *id == e.id)
                    {
                        let _ = tx.send(TrayCmd::Act(*act));
                        ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
                        ctx.request_repaint();
                    }
                }));
                let built = TrayIconBuilder::new().with_tooltip("RustWarden").with_icon(icon(false)).with_menu(Box::new(menu)).build();
                let tray = match built {
                    Ok(t) => t,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));
                gtk::glib::timeout_add_local(Duration::from_millis(250), move || {
                    while let Ok(update) = incoming.try_recv() {
                        match update {
                            Update::Badge(on) => _ = tray.set_icon(Some(icon(on))),
                            Update::Menu(state) => {
                                ticking.store(true, Ordering::SeqCst);
                                for (entry, act) in &ticks {
                                    entry.set_checked(checked(&state, *act));
                                    entry.set_enabled(enabled(&state, *act));
                                }
                                pick.set_enabled(enabled(&state, TrayAct::PickApp));
                                ticking.store(false, Ordering::SeqCst);
                            }
                        }
                    }
                    gtk::glib::ControlFlow::Continue
                });
                gtk::main();
            })
            .map_err(|e| e.to_string())?;
        ready_rx.recv_timeout(Duration::from_secs(5)).map_err(|_| "the tray didn't start in time".to_owned())??;
        Ok(Self { updates, badged: false, shown: None, rx })
    }

    /// Brings the menu's ticks up to date.
    pub fn set_menu(&mut self, state: MenuState) {
        if self.shown.as_ref() != Some(&state) {
            self.shown = Some(state.clone());
            let _ = self.updates.send(Update::Menu(state));
        }
    }

    /// Called when an entry was picked: the desktop has changed its tick, whether or not the pick takes effect.
    pub fn picked(&mut self) {
        self.shown = None;
    }

    /// Shows or hides the red "something to look at" dot on the tray icon.
    pub fn set_badge(&mut self, on: bool) {
        if on != self.badged {
            self.badged = on;
            let _ = self.updates.send(Update::Badge(on));
        }
    }
}

#[cfg(all(test, not(windows)))]
mod menu_tests {
    use super::*;

    #[test]
    fn the_menu_ticks_what_is_chosen_and_offers_what_can_be() {
        let state =
            MenuState { theme: None, mode: Some(FirewallMode::AskToConnect), modes: [true, false, true], prompt_minutes: PROMPT_FOR[1], auto_allow: false, snoozed: false, live: false, picker: false };
        assert!(!enabled(&state, TrayAct::PickApp) && enabled(&MenuState { picker: true, ..state.clone() }, TrayAct::PickApp));
        assert!(checked(&state, TrayAct::Mode(FirewallMode::AskToConnect)) && !checked(&state, TrayAct::Disable));
        assert!(checked(&state, TrayAct::Theme(None)) && !checked(&state, TrayAct::Theme(Some(Theme::Dark))));
        assert!(checked(&state, TrayAct::PromptFor(PROMPT_FOR[1])) && !checked(&state, TrayAct::Snooze));
        let offered = FirewallMode::ALL.map(|m| enabled(&state, TrayAct::Mode(m)));
        assert_eq!(offered, [true, false, true]);
        assert!(!enabled(&state, TrayAct::Snooze) && enabled(&state, TrayAct::Exit));
        // Auto-allow is offered in Prompt only, and its "Off" tick follows whether it is running.
        assert!(enabled(&state, TrayAct::AutoAllow(10)) && checked(&state, TrayAct::AutoAllow(0)));
        let off_prompt = MenuState { mode: Some(FirewallMode::ClickToBlock), auto_allow: true, ..state.clone() };
        assert!(!enabled(&off_prompt, TrayAct::AutoAllow(10)) && !checked(&off_prompt, TrayAct::AutoAllow(0)));
    }
}
