//! Firewall > Schedules: block a program between set times on chosen days ("games on school nights"). A schedule
//! blocks through the same verdicts as a click on the Firewall tab, so it works in Demo and Live mode and on both
//! systems, and it lifts only the blocks it made itself: a direction that was already blocked when it began stays
//! blocked when it ends. The window applies schedules while RustWarden is running (it usually sits in the tray).

use crate::alertrules::{ALL_DAYS, DAY_NAMES, fmt_minute};
use crate::data::{Direction, Verdict};
use serde::{Deserialize, Serialize};

/// Most schedules kept, so the list stays usable.
pub const MAX_SCHEDULES: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BlockSchedule {
    pub id: u32,
    pub enabled: bool,
    /// The program, as the Firewall tab keys it, and its name when the schedule was made.
    pub key: String,
    pub name: String,
    /// What is blocked while the schedule runs (incoming, outgoing or both).
    pub directions: Vec<Direction>,
    /// Minutes since local midnight. `from > to` runs overnight into the next day; `from == to` is the whole day.
    pub from: u16,
    pub to: u16,
    /// Bit 0 Monday .. bit 6 Sunday: the days a window starts on.
    pub days: u8,
    /// The schedule's window is running and it has done its part.
    pub active: bool,
    /// The directions it blocked when it began, which it allows again when it ends.
    pub applied: Vec<Direction>,
}

impl Default for BlockSchedule {
    fn default() -> Self {
        Self { id: 0, enabled: true, key: String::new(), name: String::new(), directions: vec![Direction::Out], from: 21 * 60, to: 7 * 60, days: ALL_DAYS, active: false, applied: Vec::new() }
    }
}

/// What a schedule wants done now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Its window began: block these directions (the ones not blocked already).
    Block(Vec<Direction>),
    /// Its window ended, or it was switched off: allow these again.
    Allow(Vec<Direction>),
}

impl BlockSchedule {
    /// Whether local time (`minute` since midnight, `weekday` with Monday 0) is inside one of its windows. An overnight
    /// window belongs to the day it starts on: Friday 22:00-07:00 still runs at 03:00 on Saturday.
    pub fn inside(&self, minute: u16, weekday: u8) -> bool {
        let on = |day: u8| self.days & (1 << (day % 7)) != 0;
        let yesterday = (weekday + 6) % 7;
        match self.from.cmp(&self.to) {
            std::cmp::Ordering::Equal => on(weekday),
            std::cmp::Ordering::Less => on(weekday) && (self.from..self.to).contains(&minute),
            std::cmp::Ordering::Greater => (on(weekday) && minute >= self.from) || (on(yesterday) && minute < self.to),
        }
    }

    /// Moves the schedule on to local time (`minute`, `weekday`). `verdict` says what each direction of its program is
    /// now. Returns the change to make, if any; the schedule remembers what it did, so call this again only after a
    /// change was made (or keep the old copy when it couldn't be).
    pub fn step(&mut self, minute: u16, weekday: u8, verdict: impl Fn(Direction) -> Verdict) -> Option<Step> {
        let want = self.enabled && self.inside(minute, weekday);
        match (want, self.active) {
            (true, false) => {
                self.active = true;
                self.applied = self.directions.iter().copied().filter(|d| verdict(*d) != Verdict::Blocked).collect();
                (!self.applied.is_empty()).then(|| Step::Block(self.applied.clone()))
            }
            (false, true) => {
                self.active = false;
                let lift = std::mem::take(&mut self.applied);
                (!lift.is_empty()).then_some(Step::Allow(lift))
            }
            _ => None,
        }
    }

    /// "Outgoing, Mon Tue Wed Thu Sun, 21:00 to 07:00".
    pub fn describe(&self) -> String {
        let what = match (self.directions.contains(&Direction::In), self.directions.contains(&Direction::Out)) {
            (true, true) => "Incoming and outgoing",
            (true, false) => "Incoming",
            _ => "Outgoing",
        };
        let days = if self.days & ALL_DAYS == ALL_DAYS { "every day".to_owned() } else { (0..7).filter(|d| self.days & (1 << d) != 0).map(|d| DAY_NAMES[d]).collect::<Vec<_>>().join(" ") };
        let hours = if self.from == self.to { "all day".to_owned() } else { format!("{} to {}{}", fmt_minute(self.from), fmt_minute(self.to), if self.from > self.to { " the next day" } else { "" }) };
        format!("{what}, {days}, {hours}")
    }
}

/// Day presets for the editor: (label, days).
pub const DAY_PRESETS: [(&str, u8); 4] = [("Every day", ALL_DAYS), ("Weekdays", 0b001_1111), ("School nights", 0b100_1111), ("Weekends", 0b110_0000)];

#[cfg(test)]
mod tests {
    use super::*;

    fn sched(from: &str, to: &str, days: u8) -> BlockSchedule {
        let m = |s: &str| crate::alertrules::parse_minute(s).unwrap();
        BlockSchedule { from: m(from), to: m(to), days, ..BlockSchedule::default() }
    }

    const MON: u8 = 0;
    const FRI: u8 = 4;
    const SAT: u8 = 5;
    const SUN: u8 = 6;

    #[test]
    fn a_daytime_window_runs_only_on_its_days_and_hours() {
        let s = sched("09:00", "17:00", 1 << MON);
        assert!(s.inside(9 * 60, MON) && s.inside(17 * 60 - 1, MON));
        assert!(!s.inside(17 * 60, MON) && !s.inside(8 * 60 + 59, MON) && !s.inside(12 * 60, 1));
    }

    #[test]
    fn an_overnight_window_belongs_to_the_day_it_starts_on() {
        // School nights: Sunday to Thursday, 21:00 to 07:00.
        let s = sched("21:00", "07:00", DAY_PRESETS[2].1);
        assert!(s.inside(22 * 60, SUN) && s.inside(3 * 60, MON), "Sunday night runs into Monday morning");
        assert!(!s.inside(22 * 60, FRI), "Friday night is not a school night");
        assert!(!s.inside(3 * 60, SUN), "early Sunday follows Saturday, which is not on");
        assert!(s.inside(3 * 60, FRI), "early Friday follows Thursday night");
        assert!(!s.inside(3 * 60, SAT), "early Saturday follows Friday night");
    }

    #[test]
    fn equal_times_mean_the_whole_day() {
        let s = sched("00:00", "00:00", 1 << SAT);
        assert!(s.inside(0, SAT) && s.inside(23 * 60 + 59, SAT) && !s.inside(12 * 60, SUN));
    }

    #[test]
    fn a_schedule_blocks_at_its_start_and_lifts_only_its_own_blocks_at_its_end() {
        let mut s = sched("21:00", "07:00", ALL_DAYS);
        s.directions = vec![Direction::In, Direction::Out];
        // Incoming was already blocked by hand: the schedule leaves it alone, then and at the end.
        let now = |d: Direction| if d == Direction::In { Verdict::Blocked } else { Verdict::Allowed };
        assert_eq!(s.step(20 * 60, MON, now), None);
        assert_eq!(s.step(21 * 60, MON, now), Some(Step::Block(vec![Direction::Out])));
        assert_eq!(s.step(23 * 60, MON, |_| Verdict::Blocked), None, "nothing more while it runs");
        assert_eq!(s.step(7 * 60, 1, |_| Verdict::Blocked), Some(Step::Allow(vec![Direction::Out])));
        assert_eq!(s.step(8 * 60, 1, |_| Verdict::Allowed), None);
    }

    #[test]
    fn switching_a_running_schedule_off_lifts_its_block() {
        let mut s = sched("00:00", "00:00", ALL_DAYS);
        assert_eq!(s.step(600, MON, |_| Verdict::Allowed), Some(Step::Block(vec![Direction::Out])));
        s.enabled = false;
        assert_eq!(s.step(601, MON, |_| Verdict::Blocked), Some(Step::Allow(vec![Direction::Out])));
        assert_eq!(s.step(602, MON, |_| Verdict::Allowed), None);
    }

    #[test]
    fn a_schedule_reads_as_a_sentence() {
        let mut s = sched("21:00", "07:00", DAY_PRESETS[2].1);
        assert_eq!(s.describe(), "Outgoing, Mon Tue Wed Thu Sun, 21:00 to 07:00 the next day");
        s.directions = vec![Direction::In, Direction::Out];
        s.from = s.to;
        s.days = ALL_DAYS;
        assert_eq!(s.describe(), "Incoming and outgoing, every day, all day");
    }

    #[test]
    fn schedules_survive_a_save_and_load() {
        let mut st = crate::settings::Settings::default();
        st.block_schedules.push(BlockSchedule { id: 3, key: "c:\\games\\game.exe".into(), name: "Game".into(), active: true, applied: vec![Direction::Out], ..sched("21:00", "07:00", 0b100_1111) });
        let back = crate::settings::Settings::from_toml(&toml::to_string(&st).unwrap()).unwrap();
        assert_eq!(back.block_schedules, st.block_schedules);
    }
}
