// Wayland doesn't let an application place its own windows, so GNOME Shell does it for RustWarden's popups: each one
// says in its title where it belongs, and this puts it there, above other windows and on every workspace.
//
// It also doesn't let an application see other windows, so "Block an app by clicking it" is done here too:
// PickWindow tints the window under the mouse and answers with the process of the one clicked.

import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import St from 'gi://St';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';

// The window's application id, and the session bus name that tells RustWarden its popups will be placed.
const APP_ID = 'rustwarden';
const BUS_NAME = 'org.rustwarden.Popups';
const OBJECT_PATH = '/org/rustwarden/Popups';
const INTERFACE = `<node><interface name="org.rustwarden.Popups">
  <method name="PickWindow"><arg type="u" direction="out" name="pid"/></method>
</interface></node>`;
// A pick nobody finishes is given up, so the screen is never left grabbed.
const PICK_SECONDS = 60;
// "RustWarden connection request|TR 12,76": the corner of the screen, then the distance from its side and its edge.
const PLACE = /^RustWarden [^|]*\|([TB])([LR]) (-?\d+),(-?\d+)$/;

export default class RustWardenPopups extends Extension {
    enable() {
        this._windows = new Map();
        this._created = global.display.connect('window-created', (_display, window) => this._watch(window));
        for (const actor of global.get_window_actors())
            this._watch(actor.meta_window);
        this._dbus = Gio.DBusExportedObject.wrapJSObject(INTERFACE, this);
        this._dbus.export(Gio.DBus.session, OBJECT_PATH);
        this._name = Gio.bus_own_name(Gio.BusType.SESSION, BUS_NAME, Gio.BusNameOwnerFlags.NONE, null, null, null);
    }

    disable() {
        this._endPick?.(0);
        Gio.bus_unown_name(this._name);
        this._dbus.unexport();
        this._dbus = null;
        global.display.disconnect(this._created);
        for (const window of [...this._windows.keys()])
            this._forget(window);
        this._windows = null;
    }

    // Answers with the process id of the window clicked, or 0: Esc, another button, no window there, or too long.
    PickWindowAsync(_params, invocation) {
        this._pick(pid => invocation.return_value(new GLib.Variant('(u)', [pid])));
    }

    _pick(answer) {
        if (this._endPick) {
            answer(0);
            return;
        }
        // Over everything, so no program sees the click.
        const cover = new St.Widget({reactive: true, can_focus: true});
        cover.set_size(global.stage.width, global.stage.height);
        const tint = new St.Widget({visible: false, style: 'background-color: rgba(224, 62, 62, 0.28); border: 3px solid #e03e3e;'});
        const hint = new St.Label({
            text: 'Click the app to block it. Esc or a right click cancels.',
            style: 'background-color: #202124; color: #ffffff; border-radius: 10px; padding: 10px 18px; font-weight: bold;',
        });
        cover.add_child(tint);
        cover.add_child(hint);
        Main.layoutManager.uiGroup.add_child(cover);
        const grab = Main.pushModal(cover);
        const monitor = Main.layoutManager.primaryMonitor;
        const [, width] = hint.get_preferred_width(-1);
        hint.set_position(monitor.x + Math.floor((monitor.width - width) / 2), monitor.y + 60);
        // GNOME 49 sets the cursor on the actor, earlier ones on the display.
        if (cover.set_cursor_type)
            cover.set_cursor_type(Clutter.CursorType.CROSSHAIR);
        else
            global.display.set_cursor(Meta.Cursor.CROSSHAIR);

        const show = window => {
            tint.visible = window !== null;
            if (window) {
                const frame = window.get_frame_rect();
                tint.set_position(frame.x, frame.y);
                tint.set_size(frame.width, frame.height);
            }
        };
        let pressed = false;
        let timeout = 0;
        this._endPick = pid => {
            this._endPick = null;
            if (timeout)
                GLib.source_remove(timeout);
            timeout = 0;
            if (!cover.set_cursor_type)
                global.display.set_cursor(Meta.Cursor.DEFAULT);
            Main.popModal(grab);
            cover.destroy();
            answer(pid);
        };
        timeout = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, PICK_SECONDS, () => {
            timeout = 0;
            this._endPick(0);
            return GLib.SOURCE_REMOVE;
        });
        cover.connect('captured-event', (_actor, event) => {
            const type = event.type();
            if (type === Clutter.EventType.MOTION) {
                show(this._windowAt(...event.get_coords()));
            } else if (type === Clutter.EventType.BUTTON_PRESS) {
                pressed = true;
            } else if (type === Clutter.EventType.BUTTON_RELEASE && pressed) {
                // Ended on the release, so the program underneath doesn't get half a click.
                const window = event.get_button() === Clutter.BUTTON_PRIMARY ? this._windowAt(...event.get_coords()) : null;
                this._endPick(Math.max(window?.get_pid() ?? 0, 0));
            } else if (type === Clutter.EventType.KEY_PRESS && event.get_key_symbol() === Clutter.KEY_Escape) {
                this._endPick(0);
            }
            return Clutter.EVENT_STOP;
        });
        cover.grab_key_focus();
    }

    // The window on top at this point of the screen, if any.
    _windowAt(x, y) {
        const workspace = global.workspace_manager.get_active_workspace();
        const windows = global.get_window_actors().map(actor => actor.meta_window).filter(window =>
            !window.minimized && window.located_on_workspace(workspace) &&
            window.get_window_type() !== Meta.WindowType.DESKTOP && window.get_window_type() !== Meta.WindowType.DOCK);
        // Sorted from the bottom of the stack to the top.
        return global.display.sort_windows_by_stacking(windows).reverse().find(window => {
            const frame = window.get_frame_rect();
            return x >= frame.x && x < frame.x + frame.width && y >= frame.y && y < frame.y + frame.height;
        }) ?? null;
    }

    _watch(window) {
        if (this._windows.has(window))
            return;
        // Every window in the session passes through here, but only RustWarden's popups are ever moved. The
        // application id arrives after the window does, so wait for it on the others instead of listening to
        // everything they do for as long as they live.
        const signals = [[window, window.connect('unmanaged', () => this._forget(window))]];
        this._windows.set(window, {signals, actor: null, actorId: 0, placing: false, later: 0, giveBack: false});
        if (window.get_wm_class() === APP_ID) {
            this._listen(window);
        } else {
            const wait = window.connect('notify::wm-class', () => {
                if (window.get_wm_class() === APP_ID)
                    this._listen(window);
            });
            signals.push([window, wait]);
        }
    }

    // The signals that keep a RustWarden popup where its title asks.
    _listen(window) {
        const entry = this._windows.get(window);
        if (!entry || entry.placing)
            return;
        entry.placing = true;
        // Never restack from inside one of the window's own signals. Raising a window there can make GNOME
        // show and focus it half way through, which is where GNOME Shell crashed. Wait for the next frame instead.
        const place = () => {
            this._dontTakeFocus(window, entry);
            if (entry.later)
                return;
            entry.later = global.compositor.get_laters().add(Meta.LaterType.BEFORE_REDRAW, () => {
                entry.later = 0;
                if (this._windows?.get(window) !== entry)
                    return GLib.SOURCE_REMOVE;
                this._place(window);
                // The title came too late to stop it taking the keyboard, so hand that back to the window before it.
                if (entry.giveBack && window.has_focus()) {
                    const workspace = global.workspace_manager.get_active_workspace();
                    global.display.get_tab_list(Meta.TabList.NORMAL, workspace).find(other => other !== window && !other.minimized)
                        ?.focus(global.get_current_time());
                }
                entry.giveBack = false;
                return GLib.SOURCE_REMOVE;
            });
        };
        // The title and size can arrive after the window does, and the size only once it has drawn.
        entry.signals.push(
            [window, window.connect('notify::title', place)],
            [window, window.connect('size-changed', place)],
            [window, window.connect('shown', place)],
            // GNOME puts a new window at the top left of the screen before anything else; if that is where it lands, move it.
            [window, window.connect('position-changed', place)],
        );
        // GNOME places a new window itself; once it has drawn, ours is the last word.
        const actor = window.get_compositor_private();
        if (actor) {
            entry.actor = actor;
            entry.actorId = actor.connect('first-frame', place);
            // Nothing left to disconnect once the actor is gone.
            actor.connect('destroy', () => {
                entry.actor = null;
                entry.actorId = 0;
            });
        }
        place();
    }

    _forget(window) {
        const entry = this._windows.get(window);
        // First, so a failure below can never leave the window in the map (and so alive) for good.
        this._windows.delete(window);
        if (!entry)
            return;
        if (entry.later)
            global.compositor.get_laters().remove(entry.later);
        entry.later = 0;
        for (const [source, id] of entry.signals) {
            try {
                source.disconnect(id);
            } catch (_e) {
                // Already gone with the window.
            }
        }
        // By the time a window is unmanaged its actor may already be disposed; its signals went with it.
        if (entry.actor && entry.actorId) {
            try {
                entry.actor.disconnect(entry.actorId);
            } catch (_e) {
                // Disposed.
            }
        }
    }

    // GNOME doesn't give a new utility window the keyboard, but it can still be clicked or reached with
    // Alt+Tab. Only for the popups: RustWarden's main window has no place in its title.
    _dontTakeFocus(window, entry) {
        if (PLACE.test(window.get_title() ?? '') && window.get_window_type() !== Meta.WindowType.UTILITY) {
            entry.giveBack = window.has_focus();
            window.set_type?.(Meta.WindowType.UTILITY);
        }
    }

    _place(window) {
        if (window.get_wm_class() !== APP_ID)
            return;
        const match = PLACE.exec(window.get_title() ?? '');
        const frame = window.get_frame_rect();
        if (!match || frame.width <= 0)
            return;
        const [, vertical, horizontal, side, edge] = match;
        const monitor = global.display.get_primary_monitor();
        // The part of the screen that panels and docks leave free.
        const area = global.workspace_manager.get_active_workspace().get_work_area_for_monitor(monitor);
        // Never off the screen, whatever the title says or whatever size the window has at the moment: a popup that
        // can't be reached can't be answered or closed.
        const clamp = (value, low, high) => Math.max(low, Math.min(value, Math.max(low, high)));
        const x = clamp(horizontal === 'R' ? area.x + area.width - frame.width - Number(side) : area.x + Number(side), area.x, area.x + area.width - frame.width);
        const y = clamp(vertical === 'B' ? area.y + area.height - frame.height - Number(edge) : area.y + Number(edge), area.y, area.y + area.height - frame.height);
        // Only when needed, since every make_above() also raises the window.
        if (!window.is_above())
            window.make_above();
        if (!window.is_on_all_workspaces())
            window.stick();
        if (frame.x !== x || frame.y !== y)
            window.move_frame(true, x, y);
    }
}
