# Behaviour baseline

The behaviour baseline learns what is **normal** for each program, and alerts you when a program steps outside it. It catches the things a rule can't: a program that suddenly talks to a new country, uploads ten times its usual amount, or wakes up at 3 a.m.

## Turning it on

**Settings > Alerts > Options > Behaviour baseline** (off by default, needs administrator rights).

| Setting | Meaning |
|---|---|
| **Learn from the last** | Days of stored traffic each baseline is built from (14 by default) |
| **Learning period** | A program's first days (7 by default), counted from when it first appears or the baseline is switched on. What it finds is [logged quietly](#while-it-learns) |
| **Repeat the same alert at most every** | Throttle, in hours |
| **Learn domains** | Also learns each program's usual **domains**, from the names it looked up (`a.cdn.github.com` counts as `github.com`). On by default; nothing is sent anywhere. |
| **Learn networks** | Also learns each program's usual **networks** (AS numbers), not just countries. Each internet address is then sent to the net-info lookup service, and Team Cymru is chosen if none is set. |

## What it learns

For each program:

- its usual **countries**, **domains** and, if switched on, **networks**,
- its usual **active hours**,
- its usual **daily volume**.

## While it learns

A program's first days (7 by default) are its learning period. They count from when RustWarden first saw the program or when you switched the baseline on, whichever is later, so switching it on doesn't raise an alert for everything your long-installed programs have ever done. Time the baseline spends [switched off](#switching-it-off-and-resetting-it) doesn't count. RustWarden still watches it: anything that would raise a behaviour alert is **logged quietly** in the Alerts log, marked *(logged while learning)*, but there's no desktop popup, no unread badge and nothing goes to notification plugins. What it saw counts as usual afterwards, so the end of the learning period doesn't bring a burst of alerts.

The traffic spike and unusual hour checks start once a program has two days of history.

## Switching it off and resetting it

Switching the baseline off **keeps what it has learned**.

- **Back on within 30 days:** it carries on where it stopped. The time it was off doesn't count toward a program's learning period or toward forgetting things not seen lately, and traffic from that time is neither learned nor alerted on.
- **Off for more than 30 days:** it starts over with a new learning period. What you marked as normal is kept.
- **Reset:** **Settings > Alerts > Options > Reset the baseline** forgets everything straight away, including what you marked as normal, and starts a new learning period. Alerts and traffic history are kept.

![The behaviour baseline settings, with the Reset button](../screenshots/settings-baseline.png)

## Seeing each program's baseline

**Alerts > Baseline** lists every program the baseline knows: whether it is still learning (and for how long) or active, what it usually moves in a day, today against the level that raises an alert, and how many entries are flagged. Search it, or sort by **Flagged**, **Name** or **Today**.

![The Baseline view](../screenshots/baseline.png)

Pick a program to see:

- its **daily volume**, with the level above which a day counts as a spike,
- its **active hours**, with the hours where activity raises an alert outlined,
- the **countries**, **domains** and **networks** it uses, each marked *usual*, *flagged* or *marked normal*, with when it was first and last seen,
- the **times and days** that raised an alert.

| Action | What it does |
|---|---|
| **Mark as normal** | A flagged entry becomes usual and stays that way |
| **Forget** | Removes the entry, so the next time it is seen it counts as new |
| **Reset this program** | Forgets everything about that program and starts its learning period again |

You can also open it from a program's **More** menu in the Firewall tab, and from a behaviour alert's **View baseline** link. Programs you have hidden or added to Incognito are left out. While the baseline is switched off, the view shows what is kept and for how long.

## The alerts

| Alert | Raised when |
|---|---|
| [Behaviour: new country, network or domain](../alerts/alert-types.md#behaviour-new-country-network-or-domain) | The program contacts a country, network or domain outside its usual set |
| [Behaviour: traffic spike](../alerts/alert-types.md#behaviour-traffic-spike) | It moves far more data in a day than usual |
| [Behaviour: unusual hour](../alerts/alert-types.md#behaviour-unusual-hour) | It's busy at an hour when it's almost never active |

Each alert says **why**, for example *"contacted a country it never used before. Usual: US, NL."* These alerts show as **purple pins** on the [Traffic graph](../traffic.md#alert-pins).

## Teaching it

When an alert is expected, press **Mark as normal** on the graph pin, on the alert's card in the Alerts log, or on its desktop popup. The baseline learns from it, and repeats are throttled.
