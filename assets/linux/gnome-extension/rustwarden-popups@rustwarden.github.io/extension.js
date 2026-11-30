// Wayland doesn't let an application place its own windows, so GNOME Shell does it for RustWarden's popups: each one
// says in its title where it belongs, and this puts it there, above other windows and on every workspace.

import Gio from 'gi://Gio';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

// The window's application id, and the session bus name that tells RustWarden its popups will be placed.
const APP_ID = 'rustwarden';
const BUS_NAME = 'org.rustwarden.Popups';
// "RustWarden connection request|TR 12,76": the corner of the screen, then the distance from its side and its edge.
const PLACE = /^RustWarden [^|]*\|([TB])([LR]) (-?\d+),(-?\d+)$/;

export default class RustWardenPopups extends Extension {
    enable() {
        this._windows = new Map();
        this._created = global.display.connect('window-created', (_display, window) => this._watch(window));
        for (const actor of global.get_window_actors())
            this._watch(actor.meta_window);
        this._name = Gio.bus_own_name(Gio.BusType.SESSION, BUS_NAME, Gio.BusNameOwnerFlags.NONE, null, null, null);
    }

    disable() {
        Gio.bus_unown_name(this._name);
        global.display.disconnect(this._created);
        for (const window of [...this._windows.keys()])
            this._forget(window);
        this._windows = null;
    }

    _watch(window) {
        if (this._windows.has(window))
            return;
        const place = () => this._place(window);
        // The application id and title can arrive after the window does, and the size only once it has drawn.
        const signals = [
            [window, window.connect('notify::wm-class', place)],
            [window, window.connect('notify::title', place)],
            [window, window.connect('size-changed', place)],
            [window, window.connect('shown', place)],
            [window, window.connect('unmanaged', () => this._forget(window))],
        ];
        // GNOME places a new window itself; once it has drawn, ours is the last word.
        const actor = window.get_compositor_private();
        if (actor)
            signals.push([actor, actor.connect('first-frame', place)]);
        this._windows.set(window, signals);
        place();
    }

    _forget(window) {
        for (const [source, id] of this._windows.get(window) ?? [])
            source.disconnect(id);
        this._windows.delete(window);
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
        const x = horizontal === 'R' ? area.x + area.width - frame.width - Number(side) : area.x + Number(side);
        const y = vertical === 'B' ? area.y + area.height - frame.height - Number(edge) : area.y + Number(edge);
        window.make_above();
        window.stick();
        if (frame.x !== x || frame.y !== y)
            window.move_frame(true, x, y);
    }
}
