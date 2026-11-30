//! System tray icon.
//!
//! Icon clicks arrive on the tray's own callback; they are forwarded over a channel
//! and wake the UI, which handles them in `RustWarden::poll_tray`.

use std::sync::mpsc::{Receiver, channel};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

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

/// The tray on Linux: the desktop shows its own menu (StatusNotifier / AppIndicator), and the icon library needs a GTK
/// event loop, which winit doesn't run, so the icon lives on a thread of its own.
/// A menu label and the action it runs.
#[cfg(not(windows))]
type MenuEntry = (&'static str, fn() -> crate::ui::TrayAct);

#[cfg(not(windows))]
pub struct Tray {
    badge: std::sync::mpsc::Sender<bool>,
    badged: bool,
    pub rx: Receiver<TrayCmd>,
}

#[cfg(not(windows))]
impl Tray {
    pub fn new(ctx: &egui::Context) -> Result<Self, String> {
        use crate::ui::TrayAct;
        use std::time::Duration;
        use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
        let (tx, rx) = channel();
        let (badge, badge_rx) = channel::<bool>();
        let (ready_tx, ready_rx) = channel::<Result<(), String>>();
        let ctx = ctx.clone();
        std::thread::Builder::new()
            .name("tray".into())
            .spawn(move || {
                if let Err(e) = gtk::init() {
                    let _ = ready_tx.send(Err(format!("GTK didn't start: {e}")));
                    return;
                }
                let menu = Menu::new();
                let entries: [MenuEntry; 6] = [
                    ("Show or hide RustWarden", || TrayAct::Toggle),
                    ("Alerts", || TrayAct::Alerts),
                    ("Settings", || TrayAct::Settings),
                    ("Snooze alerts for an hour", || TrayAct::Snooze),
                    ("Restart", || TrayAct::Restart),
                    ("Exit", || TrayAct::Exit),
                ];
                let mut acts = Vec::new();
                for (i, (label, act)) in entries.into_iter().enumerate() {
                    if i == 4 {
                        let _ = menu.append(&PredefinedMenuItem::separator());
                    }
                    let item = MenuItem::new(label, true, None);
                    let _ = menu.append(&item);
                    acts.push((item.id().clone(), act));
                }
                MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
                    if let Some((_, act)) = acts.iter().find(|(id, _)| *id == e.id) {
                        let _ = tx.send(TrayCmd::Act(act()));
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
                    while let Ok(on) = badge_rx.try_recv() {
                        let _ = tray.set_icon(Some(icon(on)));
                    }
                    gtk::glib::ControlFlow::Continue
                });
                gtk::main();
            })
            .map_err(|e| e.to_string())?;
        ready_rx.recv_timeout(Duration::from_secs(5)).map_err(|_| "the tray didn't start in time".to_owned())??;
        Ok(Self { badge, badged: false, rx })
    }

    /// Shows or hides the red "something to look at" dot on the tray icon.
    pub fn set_badge(&mut self, on: bool) {
        if on != self.badged {
            self.badged = on;
            let _ = self.badge.send(on);
        }
    }
}
