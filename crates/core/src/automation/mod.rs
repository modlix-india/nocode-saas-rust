//! Automations: a tenant's "when this happens, do that, wait, check" flow, stored as the
//! overridable `Automation` document ([`crate::docs::AutomationDoc`]). Rust only: Java has no
//! such document (its `Workflow` is storage only and nothing runs it).
//!
//! The document:
//!
//! ```text
//! trigger     { key, filter }            the event that starts a run
//! entry       { oncePerSubject, subjectPath }
//! exitWhen    [ { key, filter } ]        events that stop a waiting run
//! start       the first node's key
//! nodes       { key: { type, title, ... } }
//! transitions [ { from, to, branch } ]
//! ```
//!
//! A node's `type` is one of [`NODE_TYPES`]. An `ACTION` names what it calls in `action` and
//! what it passes in `params`. A `WAIT` holds exactly one of `for` (an ISO-8601 period),
//! `until` (an expression giving a time), `untilTime` (a time worked out from the run, see
//! [`work_out_time`]) or `untilEvent` (`{ key, filter }`, with a `timeout` period beside it).
//! A wait until a time may say `ifPassed`: "now" (the default) goes on at once when the time has
//! come already, "skip" leaves by the `missed` branch instead, or ends that path when there is
//! none. A `CHECK` holds a `condition` and leaves by the `yes` or the `otherwise` branch. A
//! `SPLIT` starts lanes that run side by side and a `JOIN` closes them.
//!
//! An `ASK` (LZT-3075) asks one question and waits for its answer: it runs its `action` as an
//! `ACTION` does, then waits for the `reply` event about its own question and leaves by the link
//! whose `branch` is the answered row's id (`rows`). Its `next` link names what follows the
//! question, where the rows that go on meet; a later answer to an answered question runs only that
//! row's steps, up to there. Each ASK has a `stage` (LZT-3079) whose answer later steps read as
//! `answers.<stage id>`. See [`engine`].
//!
//! The ad chat (LZT-3076 to LZT-3081) adds, each switched on only by an app's blocks: a reminder
//! when a question has no answer for its `remindAfter`, a finish time for the whole chat
//! (`finishAfter`, the run ends with the outcome `NO_ANSWER`), an end at once when a question is
//! not delivered (`SEND_FAILED`), stop events every run of a trigger hears (`TAKEN_OVER`), an
//! "Other answer" row and a nudge for a reply that is not an answer, and a hold on other
//! automations that message the same person while the chat runs.

pub mod catalog;
pub mod check;
pub mod engine;
pub mod expr;
pub mod guard;
pub mod one_live;
pub mod routes;
pub mod runtime;
pub mod storage_trigger;

/// The node types.
pub const ACTION: &str = "ACTION";
pub const WAIT: &str = "WAIT";
pub const CHECK: &str = "CHECK";
pub const SPLIT: &str = "SPLIT";
pub const JOIN: &str = "JOIN";
pub const END: &str = "END";
pub const ASK: &str = "ASK";
pub const NODE_TYPES: &[&str] = &[ACTION, WAIT, CHECK, SPLIT, JOIN, END, ASK];

/// An `ASK`'s link to what follows the question (LZT-3075): where its rows that go on meet. The
/// engine never walks it by itself; a later answer's row stops there.
pub const BRANCH_NEXT: &str = "next";
/// The one row of a question answered by typing (a message without quick reply buttons).
pub const ANY_ROW: &str = "any";
/// The row of a question with buttons that takes a real answer fitting no button (LZT-3077); its
/// answer is the text as typed.
pub const OTHER_ROW: &str = "other";
/// What a reply's row says when it is not an answer at all (LZT-3077): a question back, a voice
/// note, a picture. The question stays open.
pub const NONE_ROW: &str = "none";

/// A `CHECK`'s two ways out.
pub const BRANCH_YES: &str = "yes";
pub const BRANCH_OTHERWISE: &str = "otherwise";
/// The way out of a `WAIT` whose time had passed when `ifPassed` is "skip" (LZT-3031). Only that
/// wait follows it; every other step goes on by its unnamed links.
pub const BRANCH_MISSED: &str = "missed";

/// A `WAIT`'s `ifPassed`: go on at once when its time has come already (the default, what
/// `until` always did), or skip by the `missed` branch, so a reminder due before now is never sent late.
pub const IF_PASSED_NOW: &str = "now";
pub const IF_PASSED_SKIP: &str = "skip";

/// The zone `untilTime` reads its clock times (`at`, `quiet`) in when the step names none. The
/// engine runs as the client's event runner and has no time zone of the client to read, so it
/// is the zone the clients are in today.
pub const DEFAULT_TIME_ZONE: &str = "Asia/Kolkata";

/// An `untilTime` offset: a period, a leading `-` for before and an optional `+` for after, as
/// signed seconds. Unlike a `for`, zero is fine ("at the time itself").
pub fn offset_seconds(text: &str) -> Option<i64> {
    let t = text.trim();
    let (sign, rest) = match t.strip_prefix('-') {
        Some(r) => (-1, r),
        None => (1, t.strip_prefix('+').unwrap_or(t)),
    };
    i64::try_from(period_total(rest)?).ok().map(|s| sign * s)
}

/// A clock time `HH:MM` on 24 hours (`18:00`, `8:30`) as hours and minutes.
pub fn clock_time(text: &str) -> Option<(u32, u32)> {
    let (h, m) = text.trim().split_once(':')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(h) || h.len() > 2 || !digits(m) || m.len() != 2 {
        return None;
    }
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some((h, m))
}

/// The zone an `untilTime` reads clock times in: its own `tz`, else [`DEFAULT_TIME_ZONE`].
/// `None` for a name that is not a zone.
pub fn time_zone(name: Option<&str>) -> Option<chrono_tz::Tz> {
    name.map(str::trim).filter(|n| !n.is_empty()).unwrap_or(DEFAULT_TIME_ZONE).parse().ok()
}

/// The parts of an `untilTime` after `from`, as the step holds them (blank means not set).
#[derive(Debug, Default, Clone, Copy)]
pub struct TimeParts<'a> {
    pub offset: Option<&'a str>,
    pub at: Option<&'a str>,
    pub tz: Option<&'a str>,
    /// The quiet hours `(from, to)`; `to` before `from` is a window across midnight.
    pub quiet: Option<(&'a str, &'a str)>,
}

/// The time an `untilTime` waits for, in epoch milliseconds, from `from` (epoch milliseconds):
/// the offset added, then the clock set to `at` on that same local day, then, when that falls in
/// the quiet hours, moved to their end. In that order, so "the day before at 18:00" reads as
/// people say it. The error is worded for the run log ("<step> cannot wait: <error>.").
pub fn work_out_time(from: i64, p: &TimeParts) -> Result<i64, String> {
    use chrono::{TimeZone, Timelike, Utc};
    let blank = |v: Option<&str>| v.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let tz = time_zone(p.tz).ok_or_else(|| format!("\"{}\" is not a time zone", p.tz.unwrap_or_default().trim()))?;
    let mut t = from;
    if let Some(o) = blank(p.offset) {
        let s = offset_seconds(&o).ok_or_else(|| format!("\"{o}\" is not a length of time before or after"))?;
        t = s.checked_mul(1000).and_then(|ms| t.checked_add(ms)).ok_or("the time to wait until is too far away")?;
    }
    let mut local = Utc.timestamp_millis_opt(t).single().ok_or("the time to wait until is too far away")?.with_timezone(&tz);
    if let Some(a) = blank(p.at) {
        let (h, m) = clock_time(&a).ok_or_else(|| format!("\"{a}\" is not a time of day like 18:00"))?;
        local = on_day(&tz, local.date_naive(), h, m)?;
    }
    if let Some((qf, qt)) = p.quiet {
        let window = clock_time(qf).zip(clock_time(qt)).ok_or("the quiet hours are not times of day like 21:00 and 08:00")?;
        let ((fh, fm), (th, tm)) = window;
        let (start, end) = (fh * 3600 + fm * 60, th * 3600 + tm * 60);
        let now = local.time().num_seconds_from_midnight();
        let day = local.date_naive();
        // The window holds its start and not its end: 08:00 is already outside "21:00 to 08:00".
        let moved_to = if start < end {
            (now >= start && now < end).then_some(day)
        } else if start > end {
            if now >= start {
                day.succ_opt()
            } else {
                (now < end).then_some(day)
            }
        } else {
            None
        };
        if let Some(d) = moved_to {
            local = on_day(&tz, d, th, tm)?;
        }
    }
    Ok(local.timestamp_millis())
}

/// `h:m` on the local day `d`. A clock time the zone skips (a daylight saving gap) is read an
/// hour later, the first time that exists.
fn on_day(tz: &chrono_tz::Tz, d: chrono::NaiveDate, h: u32, m: u32) -> Result<chrono::DateTime<chrono_tz::Tz>, String> {
    use chrono::TimeZone;
    let local = d.and_hms_opt(h, m, 0).ok_or("the clock time is not a time of day")?;
    tz.from_local_datetime(&local)
        .earliest()
        .or_else(|| tz.from_local_datetime(&(local + chrono::TimeDelta::hours(1))).earliest())
        .ok_or_else(|| "the clock time does not exist on that day".to_string())
}

/// An ISO-8601 period (`P2D`, `PT90M`, `P1W`, `P1DT12H`) as seconds. Weeks, days, hours,
/// minutes and seconds only: a month or a year has no fixed length, so neither is accepted.
/// `None` for anything else, for an empty period (`P`, `PT`) and for zero.
pub fn period_seconds(text: &str) -> Option<u64> {
    period_total(text).filter(|s| *s > 0)
}

/// Whether `text` is a well formed period that adds up to nothing (`P0D`, `PT0M`), so the check can
/// say "waits no time" instead of "is not a length of time" (LZT-2874).
pub fn period_is_zero(text: &str) -> bool {
    period_total(text) == Some(0)
}

/// The seconds of a well formed period, zero included.
fn period_total(text: &str) -> Option<u64> {
    let rest = text.trim().strip_prefix(['P', 'p'])?;
    if rest.is_empty() {
        return None;
    }
    let (date, time) = match rest.split_once(['T', 't']) {
        Some((d, t)) => (d, Some(t)),
        None => (rest, None),
    };
    if time.is_some_and(str::is_empty) {
        return None;
    }
    let mut total: u64 = 0;
    let mut add = |part: &str, units: &[(char, u64)]| -> Option<()> {
        let mut digits = String::new();
        let mut next_unit = 0usize;
        for c in part.chars() {
            if c.is_ascii_digit() {
                digits.push(c);
                continue;
            }
            // Units come in order (W before D, H before M before S) and once each.
            let at = units[next_unit..].iter().position(|(u, _)| *u == c.to_ascii_uppercase())? + next_unit;
            let n: u64 = digits.parse().ok()?;
            total = total.checked_add(n.checked_mul(units[at].1)?)?;
            digits.clear();
            next_unit = at + 1;
        }
        digits.is_empty().then_some(())
    };
    add(date, &[('W', 604_800), ('D', 86_400)])?;
    if let Some(t) = time {
        add(t, &[('H', 3_600), ('M', 60), ('S', 1)])?;
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::{clock_time, offset_seconds, period_is_zero, period_seconds, time_zone, work_out_time, TimeParts};

    fn ms(rfc3339: &str) -> i64 {
        chrono::DateTime::parse_from_rfc3339(rfc3339).expect("a time").timestamp_millis()
    }

    #[test]
    fn offsets_clock_times_and_zones() {
        assert_eq!(offset_seconds("-PT24H"), Some(-86_400));
        assert_eq!(offset_seconds("PT2H"), Some(7_200));
        assert_eq!(offset_seconds("+P1D"), Some(86_400));
        assert_eq!(offset_seconds(" -P1DT30M "), Some(-88_200));
        assert_eq!(offset_seconds("PT0M"), Some(0), "the time itself");
        for bad in ["", "-", "--PT1H", "-24h", "P1M", "PT", "+-PT1H"] {
            assert_eq!(offset_seconds(bad), None, "{bad}");
        }
        assert_eq!(clock_time("18:00"), Some((18, 0)));
        assert_eq!(clock_time("8:30"), Some((8, 30)));
        assert_eq!(clock_time(" 00:00 "), Some((0, 0)));
        for bad in ["", "18", "24:00", "12:60", "6 PM", "18:0", "18:000", "-1:00", "1800"] {
            assert_eq!(clock_time(bad), None, "{bad}");
        }
        assert_eq!(time_zone(None), Some(chrono_tz::Asia::Kolkata), "the default");
        assert_eq!(time_zone(Some(" ")), Some(chrono_tz::Asia::Kolkata));
        assert_eq!(time_zone(Some("Europe/London")), Some(chrono_tz::Europe::London));
        assert_eq!(time_zone(Some("Mars/Base")), None);
    }

    #[test]
    fn working_out_the_time() {
        let visit = ms("2027-01-20T05:00:00Z"); // 10:30 in Kolkata
        let p = |offset, at, tz, quiet| TimeParts { offset, at, tz, quiet };
        // Offset before and after.
        assert_eq!(work_out_time(visit, &p(Some("-PT24H"), None, None, None)), Ok(ms("2027-01-19T05:00:00Z")));
        assert_eq!(work_out_time(visit, &p(Some("PT2H"), None, None, None)), Ok(ms("2027-01-20T07:00:00Z")));
        assert_eq!(work_out_time(visit, &p(None, None, None, None)), Ok(visit), "nothing set: the time itself");
        // The day before at 18:00, in the default zone and in a named one.
        assert_eq!(work_out_time(visit, &p(Some("-P1D"), Some("18:00"), None, None)), Ok(ms("2027-01-19T18:00:00+05:30")));
        assert_eq!(work_out_time(visit, &p(Some("-P1D"), Some("18:00"), Some("UTC"), None)), Ok(ms("2027-01-19T18:00:00Z")));
        // The clock is set on the local day: 01:00 UTC on the 20th is the 19th in New York.
        assert_eq!(
            work_out_time(ms("2027-01-20T01:00:00Z"), &p(None, Some("09:00"), Some("America/New_York"), None)),
            Ok(ms("2027-01-19T09:00:00-05:00"))
        );
        // A clock time a daylight saving gap skips is read an hour later.
        assert_eq!(
            work_out_time(ms("2027-03-14T12:00:00Z"), &p(None, Some("02:30"), Some("America/New_York"), None)),
            Ok(ms("2027-03-14T03:30:00-04:00"))
        );
    }

    #[test]
    fn quiet_hours_move_the_time_to_their_end() {
        let night = Some(("21:00", "08:00"));
        let p = |quiet| TimeParts { quiet, ..Default::default() };
        let at = |t: &str| work_out_time(ms(t), &p(night));
        // Late evening: to the next morning.
        assert_eq!(at("2027-01-20T22:30:00+05:30"), Ok(ms("2027-01-21T08:00:00+05:30")));
        // Early morning: to the same morning.
        assert_eq!(at("2027-01-20T06:00:00+05:30"), Ok(ms("2027-01-20T08:00:00+05:30")));
        // The start is inside, the end is not.
        assert_eq!(at("2027-01-20T21:00:00+05:30"), Ok(ms("2027-01-21T08:00:00+05:30")));
        assert_eq!(at("2027-01-20T08:00:00+05:30"), Ok(ms("2027-01-20T08:00:00+05:30")));
        assert_eq!(at("2027-01-20T20:59:00+05:30"), Ok(ms("2027-01-20T20:59:00+05:30")));
        // A window within one day.
        let lunch = TimeParts { quiet: Some(("13:00", "14:00")), ..Default::default() };
        assert_eq!(work_out_time(ms("2027-01-20T13:30:00+05:30"), &lunch), Ok(ms("2027-01-20T14:00:00+05:30")));
        assert_eq!(work_out_time(ms("2027-01-20T14:30:00+05:30"), &lunch), Ok(ms("2027-01-20T14:30:00+05:30")));
        // After the offset and the clock time: the day before at 22:00 is quiet, so 08:00 on the day.
        let late = TimeParts { offset: Some("-P1D"), at: Some("22:00"), quiet: night, ..Default::default() };
        assert_eq!(work_out_time(ms("2027-01-20T10:30:00+05:30"), &late), Ok(ms("2027-01-20T08:00:00+05:30")));
    }

    #[test]
    fn times_that_cannot_be_worked_out() {
        let t = 1_800_000_000_000;
        let e = |p: TimeParts| work_out_time(t, &p).unwrap_err();
        assert_eq!(e(TimeParts { tz: Some("Mars/Base"), ..Default::default() }), "\"Mars/Base\" is not a time zone");
        assert_eq!(e(TimeParts { offset: Some("a day"), ..Default::default() }), "\"a day\" is not a length of time before or after");
        assert_eq!(e(TimeParts { at: Some("6 PM"), ..Default::default() }), "\"6 PM\" is not a time of day like 18:00");
        assert!(e(TimeParts { quiet: Some(("9 PM", "08:00")), ..Default::default() }).contains("quiet hours"));
    }

    #[test]
    fn zero_periods() {
        for zero in ["P0D", "PT0M", "PT0S", "P0W", "p0dt0h", " P0D "] {
            assert!(period_is_zero(zero), "{zero}");
            assert_eq!(period_seconds(zero), None, "{zero}");
        }
        for not_zero in ["", "P", "PT", "P0", "P0M", "P1D", "two days", "P0DT"] {
            assert!(!period_is_zero(not_zero), "{not_zero}");
        }
    }

    #[test]
    fn periods() {
        assert_eq!(period_seconds("P2D"), Some(172_800));
        assert_eq!(period_seconds("PT90M"), Some(5_400));
        assert_eq!(period_seconds("P1W"), Some(604_800));
        assert_eq!(period_seconds("P1DT12H"), Some(129_600));
        assert_eq!(period_seconds("pt1h30m15s"), Some(5_415));
        assert_eq!(period_seconds(" P1D "), Some(86_400));
        for bad in ["", "P", "PT", "2D", "P2", "P1M", "P1Y", "PT1D", "P1H", "PT0S", "P-1D", "P1.5D", "PT1M1H", "P1D1D", "P1DT"] {
            assert_eq!(period_seconds(bad), None, "{bad}");
        }
    }
}
