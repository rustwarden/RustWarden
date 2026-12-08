# Schedules

**Firewall > Schedules**, or **More > Schedule a block…** on a program's info card on the Firewall tab.

Block a program between set times on the days you pick, for example *no games on school nights*, and have it allowed again when the time is up. It works the same on Windows and Linux, and in Demo mode.

![Schedules](../screenshots/schedules.png)

## Adding a schedule

1. Pick the **program**.
2. Choose what to **block**: outgoing, incoming, or both.
3. Type the **From** and **To** times (24-hour, such as `21:00` and `07:00`).
4. Pick the **days**, or press a preset: **Every day**, **Weekdays**, **School nights** (Sunday to Thursday) or **Weekends**.
5. Press **Add schedule**.

A window whose end is earlier than its start runs overnight and belongs to the day it **starts**: a Friday `22:00` to `07:00` schedule also covers 03:00 on Saturday morning, and a school-nights schedule doesn't block early on Sunday morning. The same start and end time means the whole day.

## What a schedule does

- When its window opens it blocks the program, exactly as clicking **Block** on the Firewall tab would, and a notice says so. When the window closes it allows the program again.
- It only lifts the blocks it made. If you had already blocked a direction by hand before the window opened, it stays blocked afterwards.
- While it runs, the row says **Blocking now**. Changing the program by hand while a schedule runs is respected until the next window.
- The switch on each row turns a schedule off without losing it; switching off a running schedule allows the program again. **Remove** does the same and deletes it.
- Schedules are saved with your settings, so **Export settings** in Settings > Other > Backup includes them.

!!! note
    Schedules are applied by RustWarden's window, so they run while RustWarden is open, which includes sitting in the tray. If RustWarden is closed when a window ends, the block is lifted the next time it starts. Changing rules needs administrator rights on Windows (or the RustWarden service on Linux); without them schedules are paused and the page says why.
