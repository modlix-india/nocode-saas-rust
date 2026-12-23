//! Charts drawn on the server for `CoreServices.Report.Pdf` (ADZ-2749): an item may carry
//! `chart: {kind, labels, series: [{name, values, kind}], format, currency}` instead of a PNG the
//! browser drew, so a PDF built with no screen (a scheduled report) still has its charts. The
//! chart becomes an inline SVG in the HTML; the pdf-render sidecar (WeasyPrint) prints SVG as it is.
//!
//! Kinds: `BAR` (bars side by side per label), `STACKED_BAR`, `LINE`, `COMBO` (bars and lines on
//! ONE axis: a series with `kind: "LINE"` is a line), `SHARE` (one whole split into its parts, as
//! one segmented bar with a legend of value and percent) and `FUNNEL` (steps against the first).
//! `SHARE` and `FUNNEL` take one series. Look: a neutral palette in a fixed order (never cycled,
//! so at most 8 series), thin axes, a recessive grid, no rounded corners, values in ink colours,
//! selected value labels. Every text is escaped.

use serde_json::Value;

use super::pdf::{at, escape, group};
use super::spec::{Obj, ReportError, R};

pub const MAX_SERIES: usize = 8;
pub const MAX_LABELS: usize = 400;
/// Values of all series together.
pub const MAX_POINTS: usize = 400;
/// Parts of a SHARE before the rest folds into "Other"; steps of a FUNNEL.
const MAX_PARTS: usize = 8;
const MAX_STEPS: usize = 12;

/// Categorical slots, in this order (light surface).
pub const PALETTE: [&str; 8] = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948"];
const INK: &str = "#111111";
const INK_2: &str = "#555555";
const GRID: &str = "#e6e6e6";
const AXIS: &str = "#9a9a9a";

const W: f64 = 680.0;
const FONT: &str = "font-family=\"DejaVu Sans, Arial, Helvetica, sans-serif\"";

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Bar,
    StackedBar,
    Line,
    Combo,
    Share,
    Funnel,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Series {
    pub name: String,
    pub values: Vec<Option<f64>>,
    pub line: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Chart {
    pub kind: Kind,
    pub labels: Vec<String>,
    pub series: Vec<Series>,
    pub format: Option<String>,
    pub currency: Option<String>,
}

fn err<T>(code: &'static str, path: impl Into<String>, message: impl Into<String>) -> R<T> {
    Err(ReportError::new(code, path, message))
}

fn label_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.trim().to_string(),
        other => other.to_string(),
    }
}

/// Reads and checks `item.chart`.
pub fn parse(v: &Value, path: &str) -> R<Chart> {
    let Value::Object(o) = v else { return err("BAD_KIND", path, format!("{path} must be an object (kind, labels, series).")) };
    keys(o, &["kind", "labels", "series", "format", "currency", "rows", "x", "by", "value", "skip", "reverse"], path)?;
    let kind = match o.get("kind").and_then(Value::as_str).map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("BAR") => Kind::Bar,
        Some("STACKED_BAR") => Kind::StackedBar,
        Some("LINE") => Kind::Line,
        Some("COMBO") => Kind::Combo,
        Some("SHARE") => Kind::Share,
        Some("FUNNEL") => Kind::Funnel,
        _ => return err("BAD_KIND", format!("{path}.kind"), "A chart kind is BAR, STACKED_BAR, LINE, COMBO, SHARE or FUNNEL."),
    };
    // From rows (a function's own answer): the labels and series are read out of them first.
    let from_rows = match o.get("rows") {
        None | Some(Value::Null) => None,
        Some(_) => Some(rows_to_series(o, path)?),
    };
    let labels: Vec<String> = match (&from_rows, o.get("labels")) {
        (Some((l, _)), _) => l.clone(),
        (None, Some(Value::Array(a))) => a.iter().map(label_text).collect(),
        _ => return err("BAD_KIND", format!("{path}.labels"), format!("{path}.labels must be a list.")),
    };
    if labels.len() > MAX_LABELS {
        return err("TOO_MANY", format!("{path}.labels"), format!("A chart takes at most {MAX_LABELS} labels; this one has {}.", labels.len()));
    }
    let series_in = match (&from_rows, o.get("series")) {
        (Some((_, s)), _) => s.as_slice(),
        (None, Some(Value::Array(a))) => a.as_slice(),
        _ => return err("BAD_KIND", format!("{path}.series"), format!("{path}.series must be a list.")),
    };
    if series_in.len() > MAX_SERIES {
        return err("TOO_MANY", format!("{path}.series"), format!("A chart takes at most {MAX_SERIES} series; this one has {}.", series_in.len()));
    }
    if series_in.len() * labels.len() > MAX_POINTS {
        return err("TOO_MANY", format!("{path}.series"), format!("A chart takes at most {MAX_POINTS} values in all."));
    }
    if matches!(kind, Kind::Share | Kind::Funnel) && series_in.len() > 1 {
        return err("BAD_KIND", format!("{path}.series"), "A SHARE or FUNNEL chart takes one series.");
    }
    if kind == Kind::Funnel && labels.len() > MAX_STEPS {
        return err("TOO_MANY", format!("{path}.labels"), format!("A FUNNEL takes at most {MAX_STEPS} steps."));
    }
    let mut series = Vec::new();
    for (i, s) in series_in.iter().enumerate() {
        let sp = format!("{path}.series[{i}]");
        let Value::Object(so) = s else { return err("BAD_KIND", sp.clone(), format!("{sp} must be an object (name, values).")) };
        keys(so, &["name", "values", "kind"], &sp)?;
        let name = match so.get("name") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(n)) => n.trim().to_string(),
            Some(_) => return err("BAD_KIND", format!("{sp}.name"), format!("{sp}.name must be a text.")),
        };
        // Only a COMBO mixes: there a series is a bar unless its kind is LINE.
        let as_line = match so.get("kind") {
            None | Some(Value::Null) => false,
            Some(Value::String(k)) if k.trim().eq_ignore_ascii_case("LINE") => true,
            Some(Value::String(k)) if k.trim().eq_ignore_ascii_case("BAR") => false,
            Some(_) => return err("BAD_KIND", format!("{sp}.kind"), "A series kind is BAR or LINE."),
        };
        let line = kind == Kind::Line || (kind == Kind::Combo && as_line);
        let values_in = match so.get("values") {
            Some(Value::Array(a)) => a.as_slice(),
            _ => return err("BAD_KIND", format!("{sp}.values"), format!("{sp}.values must be a list of numbers.")),
        };
        if values_in.len() > labels.len() {
            return err("BAD_KIND", format!("{sp}.values"), format!("{sp} has {} values for {} labels.", values_in.len(), labels.len()));
        }
        let mut values = Vec::with_capacity(labels.len());
        for (j, x) in values_in.iter().enumerate() {
            let n = match x {
                Value::Null => None,
                Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
                _ => return err("BAD_KIND", format!("{sp}.values[{j}]"), "A chart value must be a number or null."),
            };
            if n.is_some_and(|f| f < 0.0) && matches!(kind, Kind::StackedBar | Kind::Share | Kind::Funnel) {
                return err("BAD_KIND", format!("{sp}.values[{j}]"), "A STACKED_BAR, SHARE or FUNNEL value cannot be below zero.");
            }
            values.push(n);
        }
        values.resize(labels.len(), None);
        series.push(Series { name, values, line });
    }
    let text = |k: &str| -> R<Option<String>> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.trim().to_string())),
            Some(_) => err("BAD_KIND", format!("{path}.{k}"), format!("{path}.{k} must be a text.")),
        }
    };
    Ok(Chart { kind, labels, series, format: text("format")?, currency: text("currency")? })
}

/// `rows` with `x` (the key of the label) and either `series: [{name, key, kind}]` (a series per
/// key) or `by` and `value` (a series per value of `by`, in the order met). Rows whose `x` or `by`
/// text is in `skip` are left out; equal labels add up; `reverse` turns the label order round
/// (a newest first answer drawn oldest first). Answers the labels and the series as `parse` reads them.
fn rows_to_series(o: &Obj, path: &str) -> R<(Vec<String>, Vec<Value>)> {
    if o.contains_key("labels") {
        return err("BAD_KIND", format!("{path}.labels"), "A chart takes labels or rows, not both.");
    }
    let Some(Value::Array(rows)) = o.get("rows") else { return err("BAD_KIND", format!("{path}.rows"), format!("{path}.rows must be a list of objects.")) };
    if rows.len() > MAX_POINTS {
        return err("TOO_MANY", format!("{path}.rows"), format!("A chart takes at most {MAX_POINTS} rows."));
    }
    let key = |k: &str| -> R<Option<String>> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.trim().to_string())),
            Some(_) => err("BAD_KIND", format!("{path}.{k}"), format!("{path}.{k} must be a key of the rows.")),
        }
    };
    let Some(x) = key("x")? else { return err("BAD_KIND", format!("{path}.x"), "Rows need x: the key of each label.") };
    let by = key("by")?;
    let value = key("value")?;
    let skip: Vec<String> = match o.get("skip") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) => a.iter().map(label_text).collect(),
        Some(_) => return err("BAD_KIND", format!("{path}.skip"), format!("{path}.skip must be a list of texts.")),
    };
    let reverse = matches!(o.get("reverse"), Some(Value::Bool(true)));
    // (name, key, kind) per series.
    let wanted: Vec<(String, String, Option<String>)> = match (&by, o.get("series")) {
        (Some(_), Some(s)) if !s.is_null() => return err("BAD_KIND", format!("{path}.series"), "Rows take series or by, not both."),
        (Some(_), _) => {
            if value.is_none() {
                return err("BAD_KIND", format!("{path}.value"), "With by, value names the key of the number.");
            }
            vec![]
        }
        (None, Some(Value::Array(a))) => {
            let mut out = Vec::new();
            for (i, s) in a.iter().enumerate() {
                let sp = format!("{path}.series[{i}]");
                let Value::Object(so) = s else { return err("BAD_KIND", sp.clone(), format!("{sp} must be an object (name, key).")) };
                keys(so, &["name", "key", "kind"], &sp)?;
                let Some(Value::String(k)) = so.get("key") else { return err("BAD_KIND", format!("{sp}.key"), format!("{sp}.key must be the key of the rows' number.")) };
                let name = so.get("name").map(label_text).unwrap_or_default();
                let kind = so.get("kind").and_then(Value::as_str).map(str::to_string);
                out.push((name, k.clone(), kind));
            }
            out
        }
        _ => return err("BAD_KIND", format!("{path}.series"), "Rows need series ([{name, key}]) or by and value."),
    };
    let mut labels: Vec<String> = Vec::new();
    let mut groups: Vec<String> = Vec::new();
    // (label index, series index, value)
    let mut cells: Vec<(usize, usize, f64)> = Vec::new();
    for (j, r) in rows.iter().enumerate() {
        let Value::Object(ro) = r else { return err("BAD_KIND", format!("{path}.rows[{j}]"), format!("{path}.rows[{j}] must be an object.")) };
        let l = label_text(at(ro, &x).unwrap_or(&Value::Null));
        if skip.contains(&l) {
            continue;
        }
        let g = by.as_ref().map(|b| label_text(at(ro, b).unwrap_or(&Value::Null)));
        if g.as_ref().is_some_and(|g| skip.contains(g)) {
            continue;
        }
        let li = labels.iter().position(|e| *e == l).unwrap_or_else(|| {
            labels.push(l.clone());
            labels.len() - 1
        });
        let num = |k: &str| at(ro, k).and_then(Value::as_f64).filter(|f| f.is_finite());
        match (&g, &value) {
            (Some(g), Some(v)) => {
                let gi = groups.iter().position(|e| e == g).unwrap_or_else(|| {
                    groups.push(g.clone());
                    groups.len() - 1
                });
                if let Some(n) = num(v) {
                    cells.push((li, gi, n));
                }
            }
            _ => {
                for (si, (_, k, _)) in wanted.iter().enumerate() {
                    if let Some(n) = num(k) {
                        cells.push((li, si, n));
                    }
                }
            }
        }
    }
    let names: Vec<(String, Option<String>)> = if by.is_some() { groups.into_iter().map(|g| (g, None)).collect() } else { wanted.into_iter().map(|(n, _, k)| (n, k)).collect() };
    let mut grid: Vec<Vec<Option<f64>>> = vec![vec![None; labels.len()]; names.len()];
    for (li, si, n) in cells {
        let c = &mut grid[si][li];
        *c = Some(c.unwrap_or(0.0) + n);
    }
    if reverse {
        labels.reverse();
        grid.iter_mut().for_each(|g| g.reverse());
    }
    let series = names
        .into_iter()
        .zip(grid)
        .map(|((name, kind), values)| {
            let mut s = serde_json::Map::new();
            s.insert("name".into(), Value::String(name));
            s.insert("values".into(), Value::Array(values.into_iter().map(|v| v.map_or(Value::Null, |f| serde_json::json!(f))).collect()));
            if let Some(k) = kind {
                s.insert("kind".into(), Value::String(k));
            }
            Value::Object(s)
        })
        .collect();
    Ok((labels, series))
}

fn keys(o: &Obj, known: &[&str], path: &str) -> R<()> {
    match o.keys().find(|k| !known.contains(&k.as_str())) {
        Some(k) => err("BAD_KIND", format!("{path}.{k}"), format!("'{k}' is not something {path} takes ({}).", known.join(", "))),
        None => Ok(()),
    }
}

/// A value in full: grouped digits, `%` or the currency.
pub fn full(x: f64, format: Option<&str>, currency: Option<&str>, indian: bool) -> String {
    match format {
        Some("PERCENT") => format!("{}%", group(x, 1, indian)),
        Some("MONEY") => match currency {
            Some(c) => format!("{c} {}", group(x, 0, indian)),
            None => group(x, 0, indian),
        },
        _ => group(x, if x.abs() >= 100.0 { 0 } else { 2 }, indian),
    }
}

/// A value in short, for axes and labels: 1.2K, 3.4M; 1.2L, 3.4Cr when `indian`.
pub fn short(x: f64, format: Option<&str>, currency: Option<&str>, indian: bool) -> String {
    let a = x.abs();
    let scaled = if indian {
        [(1e7, "Cr"), (1e5, "L"), (1e3, "K")].into_iter().find(|(d, _)| a >= *d)
    } else {
        [(1e9, "B"), (1e6, "M"), (1e3, "K")].into_iter().find(|(d, _)| a >= *d)
    };
    let body = match scaled {
        Some((d, u)) => {
            let v = x / d;
            format!("{}{u}", group(v, if v.abs() >= 100.0 { 0 } else { 1 }, false))
        }
        None => group(x, if a >= 100.0 || a == a.trunc() { 0 } else { 1 }, false),
    };
    match format {
        Some("PERCENT") => format!("{body}%"),
        Some("MONEY") => match currency {
            Some(c) => format!("{} {body}", c),
            None => body,
        },
        _ => body,
    }
}

/// Tick values from `lo` to `hi` (both inside), about `n` steps of 1, 2, 2.5 or 5 times a power of ten.
pub fn ticks(lo: f64, hi: f64, n: usize) -> Vec<f64> {
    let (lo, hi) = if hi <= lo { (lo.min(0.0), lo.max(0.0) + 1.0) } else { (lo, hi) };
    let raw = (hi - lo) / n.max(1) as f64;
    let p = 10f64.powf(raw.log10().floor());
    let step = [1.0, 2.0, 2.5, 5.0, 10.0].into_iter().map(|m| m * p).find(|s| *s >= raw).unwrap_or(10.0 * p);
    let start = (lo / step).floor() * step;
    let mut out = Vec::new();
    // From the step at or below `lo` up to the first step at or above `hi`.
    let mut i = 0.0;
    loop {
        let t = start + i * step;
        out.push(if t.abs() < step * 1e-9 { 0.0 } else { t });
        if t >= hi - step * 1e-9 || out.len() >= 50 {
            break;
        }
        i += 1.0;
    }
    out
}

fn f(x: f64) -> String {
    let s = format!("{x:.1}");
    s.strip_suffix(".0").map(str::to_string).unwrap_or(s)
}

fn text_el(x: f64, y: f64, anchor: &str, size: f64, fill: &str, s: &str) -> String {
    format!("<text x=\"{}\" y=\"{}\" text-anchor=\"{anchor}\" font-size=\"{}\" fill=\"{fill}\">{}</text>", f(x), f(y), f(size), escape(s))
}

/// At most `n` characters, with an ellipsis.
fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n.saturating_sub(1)).collect::<String>())
    }
}

fn open(h: f64, title: &str) -> String {
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" class=\"svg-chart\" viewBox=\"0 0 {W} {}\" width=\"{W}\" height=\"{}\" role=\"img\" {FONT}><title>{}</title>",
        f(h),
        f(h),
        escape(title)
    )
}

/// A legend row, laid out left to right (wrapping); returns the SVG and its height.
fn legend(entries: &[(String, &str, bool)], y0: f64) -> (String, f64) {
    let mut s = String::new();
    let (mut x, mut y) = (0.0, y0);
    for (name, colour, line) in entries {
        let w = 18.0 + name.chars().count().min(40) as f64 * 7.0 + 14.0;
        if x > 0.0 && x + w > W {
            x = 0.0;
            y += 16.0;
        }
        if *line {
            s.push_str(&format!("<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"{colour}\" stroke-width=\"2\"/>", f(x), f(y + 5.0), f(x + 12.0), f(y + 5.0)));
        } else {
            s.push_str(&format!("<rect x=\"{}\" y=\"{}\" width=\"10\" height=\"10\" fill=\"{colour}\"/>", f(x), f(y)));
        }
        s.push_str(&text_el(x + 16.0, y + 9.0, "start", 10.5, INK_2, &clip(name, 40)));
        x += w;
    }
    (s, y + 16.0 - y0)
}

/// The chart as an SVG element; `title` names it for readers of the file.
pub fn svg(c: &Chart, title: &str, indian: bool) -> String {
    // A month with no numbers (none, or all zero) is a valid month: a short line instead of empty axes.
    if c.series.iter().all(|s| s.values.iter().all(|v| v.is_none_or(|x| x == 0.0))) {
        let mut out = open(24.0, title);
        out.push_str(&text_el(0.0, 16.0, "start", 10.5, INK_2, "No data for this period."));
        out.push_str("</svg>");
        return out;
    }
    match c.kind {
        Kind::Share => share(c, title, indian),
        Kind::Funnel => funnel(c, title, indian),
        _ => axes(c, title, indian),
    }
}

fn axes(c: &Chart, title: &str, indian: bool) -> String {
    let fmt = c.format.as_deref();
    let cur = c.currency.as_deref();
    let n = c.labels.len();
    let stacked = c.kind == Kind::StackedBar;
    // The value range: stacks add up, everything else is per value; zero is always in.
    let (mut lo, mut hi) = (0f64, 0f64);
    for j in 0..n {
        if stacked {
            let sum: f64 = c.series.iter().filter_map(|s| s.values[j]).sum();
            hi = hi.max(sum);
        } else {
            for s in &c.series {
                if let Some(v) = s.values[j] {
                    lo = lo.min(v);
                    hi = hi.max(v);
                }
            }
        }
    }
    let t = ticks(lo, hi, 4);
    let (y_lo, y_hi) = (*t.first().unwrap_or(&0.0), *t.last().unwrap_or(&1.0));
    let span = if y_hi > y_lo { y_hi - y_lo } else { 1.0 };

    let mut out = String::new();
    // A legend for two or more series; one series is named by the item's title.
    let (leg, leg_h) = if c.series.len() >= 2 {
        let entries: Vec<(String, &str, bool)> = c.series.iter().enumerate().map(|(i, s)| (s.name.clone(), PALETTE[i], s.line)).collect();
        legend(&entries, 0.0)
    } else {
        (String::new(), 0.0)
    };
    let tick_w = t.iter().map(|v| short(*v, fmt, cur, indian).chars().count()).max().unwrap_or(1) as f64 * 6.4 + 10.0;
    let (left, right, top) = (tick_w.max(28.0), 8.0, leg_h + 14.0);
    let plot_h = 190.0;
    let bottom = top + plot_h;
    let h = bottom + 30.0;
    let pw = W - left - right;
    let y = |v: f64| bottom - (v - y_lo) / span * plot_h;
    let band = if n > 0 { pw / n as f64 } else { pw };
    let cx = |j: usize| left + band * (j as f64 + 0.5);

    out.push_str(&open(h, title));
    out.push_str(&leg);
    // Grid and y ticks.
    for v in &t {
        let yy = y(*v);
        out.push_str(&format!("<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"{GRID}\" stroke-width=\"0.8\"/>", f(left), f(yy), f(W - right), f(yy)));
        out.push_str(&text_el(left - 5.0, yy + 3.0, "end", 9.5, INK_2, &short(*v, fmt, cur, indian)));
    }
    // Baseline at zero.
    let y0 = y(0f64.clamp(y_lo, y_hi));
    out.push_str(&format!("<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"{AXIS}\" stroke-width=\"1\"/>", f(left), f(y0), f(W - right), f(y0)));
    // X labels, thinned to what fits.
    let longest = c.labels.iter().map(|l| l.chars().count().min(14)).max().unwrap_or(1) as f64 * 6.2 + 6.0;
    let every = ((longest / band).ceil() as usize).max(1);
    for (j, l) in c.labels.iter().enumerate() {
        if j % every == 0 {
            out.push_str(&text_el(cx(j), bottom + 13.0, "middle", 9.5, INK_2, &clip(l, 14)));
        }
    }

    let bars: Vec<(usize, &Series)> = c.series.iter().enumerate().filter(|(_, s)| !s.line).collect();
    let one_bar_series = bars.len() == 1 && c.series.len() == 1;
    if !bars.is_empty() {
        let group_w = band * 0.72;
        if stacked {
            let bw = group_w.min(44.0);
            for j in 0..n {
                let mut base = 0.0;
                for (i, s) in &bars {
                    let Some(v) = s.values[j].filter(|v| *v > 0.0) else { continue };
                    let (ya, yb) = (y(base + v), y(base));
                    // A 1 px surface gap between stacked parts.
                    let hgt = (yb - ya - if base > 0.0 { 1.0 } else { 0.0 }).max(0.0);
                    out.push_str(&format!("<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\"/>", f(cx(j) - bw / 2.0), f(ya), f(bw), f(hgt), PALETTE[*i]));
                    base += v;
                }
                if base > 0.0 && n <= 16 {
                    out.push_str(&text_el(cx(j), y(base) - 4.0, "middle", 9.5, INK, &short(base, fmt, cur, indian)));
                }
            }
        } else {
            let k = bars.len() as f64;
            let gap = if k > 1.0 { 2.0 } else { 0.0 };
            let bw = ((group_w - gap * (k - 1.0)) / k).clamp(1.0, 36.0);
            let total = bw * k + gap * (k - 1.0);
            for j in 0..n {
                for (b, (i, s)) in bars.iter().enumerate() {
                    let Some(v) = s.values[j] else { continue };
                    let x = cx(j) - total / 2.0 + b as f64 * (bw + gap);
                    let (ya, yb) = if v >= 0.0 { (y(v), y0) } else { (y0, y(v)) };
                    out.push_str(&format!("<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\"/>", f(x), f(ya), f(bw), f((yb - ya).max(0.0)), PALETTE[*i]));
                    if one_bar_series && n <= 16 {
                        let ly = if v >= 0.0 { ya - 4.0 } else { yb + 10.0 };
                        out.push_str(&text_el(x + bw / 2.0, ly, "middle", 9.5, INK, &short(v, fmt, cur, indian)));
                    }
                }
            }
        }
    }
    for (i, s) in c.series.iter().enumerate().filter(|(_, s)| s.line) {
        // Gaps (null) break the line.
        let mut d = String::new();
        let mut pen = false;
        for j in 0..n {
            match s.values[j] {
                Some(v) => {
                    d.push_str(&format!("{}{},{} ", if pen { "L" } else { "M" }, f(cx(j)), f(y(v))));
                    pen = true;
                }
                None => pen = false,
            }
        }
        out.push_str(&format!("<path d=\"{}\" fill=\"none\" stroke=\"{}\" stroke-width=\"2\" stroke-linejoin=\"round\"/>", d.trim_end(), PALETTE[i]));
        if n <= 31 {
            for j in 0..n {
                if let Some(v) = s.values[j] {
                    out.push_str(&format!("<circle cx=\"{}\" cy=\"{}\" r=\"3\" fill=\"{}\" stroke=\"#ffffff\" stroke-width=\"1.5\"/>", f(cx(j)), f(y(v)), PALETTE[i]));
                }
            }
        }
        // The last value is named at its end.
        if let Some((j, v)) = (0..n).rev().find_map(|j| s.values[j].map(|v| (j, v))) {
            out.push_str(&text_el(cx(j), y(v) - 7.0, "middle", 9.5, INK, &short(v, fmt, cur, indian)));
        }
    }
    out.push_str("</svg>");
    out
}

fn share(c: &Chart, title: &str, indian: bool) -> String {
    let fmt = c.format.as_deref();
    let cur = c.currency.as_deref();
    let mut parts: Vec<(String, f64)> = match c.series.first() {
        Some(s) => c.labels.iter().zip(&s.values).filter_map(|(l, v)| v.filter(|x| *x > 0.0).map(|x| (l.clone(), x))).collect(),
        None => vec![],
    };
    // The order given is kept; past 8 parts the smallest fold into "Other".
    if parts.len() > MAX_PARTS {
        let mut by_size: Vec<usize> = (0..parts.len()).collect();
        by_size.sort_by(|a, b| parts[*b].1.total_cmp(&parts[*a].1));
        let keep: std::collections::HashSet<usize> = by_size.into_iter().take(MAX_PARTS - 1).collect();
        let other: f64 = parts.iter().enumerate().filter(|(i, _)| !keep.contains(i)).map(|(_, p)| p.1).sum();
        parts = parts.into_iter().enumerate().filter(|(i, _)| keep.contains(i)).map(|(_, p)| p).collect();
        parts.push(("Other".into(), other));
    }
    let total: f64 = parts.iter().map(|p| p.1).sum();
    let rows = parts.len() as f64;
    let h = 40.0 + rows * 16.0 + 6.0;
    let mut out = open(h, title);
    if total <= 0.0 {
        out.push_str(&text_el(0.0, 20.0, "start", 10.5, INK_2, "No data for this period."));
        out.push_str("</svg>");
        return out;
    }
    let mut x = 0.0;
    for (i, (_, v)) in parts.iter().enumerate() {
        let w = v / total * W;
        let gap = if i + 1 < parts.len() { 2.0 } else { 0.0 };
        out.push_str(&format!("<rect x=\"{}\" y=\"0\" width=\"{}\" height=\"26\" fill=\"{}\"/>", f(x), f((w - gap).max(0.5)), PALETTE[i]));
        x += w;
    }
    for (i, (name, v)) in parts.iter().enumerate() {
        let yy = 40.0 + i as f64 * 16.0;
        out.push_str(&format!("<rect x=\"0\" y=\"{}\" width=\"10\" height=\"10\" fill=\"{}\"/>", f(yy), PALETTE[i]));
        out.push_str(&text_el(16.0, yy + 9.0, "start", 10.5, INK, &clip(name, 48)));
        out.push_str(&text_el(W - 60.0, yy + 9.0, "end", 10.5, INK, &full(*v, fmt, cur, indian)));
        out.push_str(&text_el(W, yy + 9.0, "end", 10.5, INK_2, &format!("{}%", group(v / total * 100.0, 1, false))));
    }
    out.push_str("</svg>");
    out
}

fn funnel(c: &Chart, title: &str, indian: bool) -> String {
    let fmt = c.format.as_deref();
    let cur = c.currency.as_deref();
    let values: Vec<Option<f64>> = c.series.first().map(|s| s.values.clone()).unwrap_or_default();
    let first = values.first().copied().flatten().unwrap_or(0.0);
    let max = values.iter().flatten().fold(0f64, |a, b| a.max(*b));
    let (label_w, value_w, row) = (170.0, 150.0, 24.0);
    let bar_w = W - label_w - value_w;
    let h = c.labels.len() as f64 * row + 4.0;
    let mut out = open(h, title);
    for (j, l) in c.labels.iter().enumerate() {
        let yy = j as f64 * row;
        out.push_str(&text_el(label_w - 8.0, yy + 15.0, "end", 10.5, INK, &clip(l, 28)));
        let v = values.get(j).copied().flatten();
        if let Some(v) = v {
            let w = if max > 0.0 { v / max * bar_w } else { 0.0 };
            out.push_str(&format!("<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\"/>", f(label_w), f(yy + 3.0), f(w.max(0.5)), f(row - 6.0), PALETTE[0]));
            let pct = if j > 0 && first > 0.0 { format!("  ({}% of first)", group(v / first * 100.0, 1, false)) } else { String::new() };
            out.push_str(&text_el(label_w + w + 6.0, yy + 15.0, "start", 10.5, INK, &format!("{}{pct}", full(v, fmt, cur, indian))));
        }
    }
    out.push_str("</svg>");
    out
}
