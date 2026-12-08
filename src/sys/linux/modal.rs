//! Keeping dialogs on top of the main window. Window handles are Windows-only; these are no-ops on Linux.
#![allow(dead_code)] // Mirrors the Windows module's API; not every item has a Linux caller.

pub fn set_main(_hwnd: isize) {}

pub fn main() -> isize {
    0
}

pub fn find_all(_title: &str) -> Vec<isize> {
    Vec::new()
}

pub fn find(_title: &str) -> Option<isize> {
    None
}

pub fn use_exe_icons(_hwnd: isize) {}

pub fn adopt(_dialog: isize, _owner: isize, _dark: bool) {}

pub fn hold(_owner: isize) {}

pub fn release_unheld() {}
