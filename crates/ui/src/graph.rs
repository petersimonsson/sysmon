//! The multi-line chart in the graph panel, and the pure helpers behind it.

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::rc::Rc;

use gpui_kit::*;
use sysmon_model::Metric;
use sysmon_model::SeriesTarget;
use sysmon_model::series::ProcFrame;

use crate::format;
use crate::widgets::stroke;

/// Time windows offered for the graph, in seconds.
pub const WINDOWS_S: [u64; 3] = [60, 300, 600];

/// One line to draw.
pub struct Line {
    pub color: Hsla,
    pub points: Vec<(u64, Option<f32>)>,
}

/// Graph lines kept between redraws, extended by the samples added since.
///
/// A line only changes when a sample arrives, but the chart redraws on every
/// mouse move. Recomputing a subtree's line walks every process of every
/// sample (about 5 ms per line for 490 processes over 10 minutes), so eight
/// of them made each redraw take 39 ms.
pub struct LineCache<K> {
    lines: HashMap<K, Vec<(u64, Option<f32>)>>,
}

impl<K> Default for LineCache<K> {
    fn default() -> Self {
        Self {
            lines: HashMap::new(),
        }
    }
}

impl<K: Hash + Eq> LineCache<K> {
    /// The line for `target`'s `metric` over `history`, from `since_ns` on.
    /// Only samples added since the last call are computed, unless the
    /// history no longer matches what was cached (cleared after a clock
    /// step, or rebuilt), when the line is computed afresh.
    pub fn line(
        &mut self,
        key: K,
        history: &VecDeque<ProcFrame>,
        target: SeriesTarget,
        metric: Metric,
        since_ns: u64,
    ) -> Vec<(u64, Option<f32>)> {
        let line = self.lines.entry(key).or_default();
        // Drop samples that have left the history.
        match history.front() {
            Some(front) => {
                let gone = line.partition_point(|p| p.0 < front.ts_unix_ns);
                line.drain(..gone);
            }
            None => line.clear(),
        }
        // The cached part must be exactly the history's first samples.
        let from = match line.last() {
            None => 0,
            Some(&(ts, _)) => {
                let i = history.partition_point(|f| f.ts_unix_ns <= ts);
                if i == line.len() && history[i - 1].ts_unix_ns == ts {
                    i
                } else {
                    line.clear();
                    0
                }
            }
        };
        line.extend(sysmon_model::series::series(
            history.range(from..),
            target,
            metric,
        ));
        let start = line.partition_point(|p| p.0 < since_ns);
        line[start..].to_vec()
    }

    /// Forget lines not wanted any more.
    pub fn retain(&mut self, keep: impl Fn(&K) -> bool) {
        self.lines.retain(|k, _| keep(k));
    }

    /// Forget everything (the data behind it was rebuilt).
    pub fn clear(&mut self) {
        self.lines.clear();
    }
}

/// Round up to 1, 2 or 5 × 10ⁿ so axis labels are readable.
pub fn nice_ceiling(v: f32) -> f32 {
    if v <= 0.0 || !v.is_finite() {
        return 1.0;
    }
    let mag = 10f32.powf(v.log10().floor());
    let n = v / mag;
    let step = if n <= 1.0 {
        1.0
    } else if n <= 2.0 {
        2.0
    } else if n <= 5.0 {
        5.0
    } else {
        10.0
    };
    step * mag
}

/// The top of the y axis for these lines.
pub fn y_max(metric: Metric, lines: &[Line]) -> f32 {
    let max = lines
        .iter()
        .flat_map(|l| l.points.iter().filter_map(|(_, v)| *v))
        .fold(0.0f32, f32::max);
    match metric {
        // Scaled to the lines, like the rest: a 0-100 % frame left typical
        // processes (a few %) flat along the bottom. At least 1 %, so an
        // idle process's noise doesn't fill the chart.
        Metric::Cpu | Metric::MemPct => nice_ceiling(max.max(1.0)),
        Metric::Threads => nice_ceiling(max.max(4.0)),
        Metric::Virt | Metric::Rss | Metric::Shr => nice_size_ceiling(max.max(1024.0)),
    }
}

/// Like [`nice_ceiling`] for sizes in KiB, in binary units, so the axis
/// reads 500 MiB or 2 GiB rather than 9.5 GiB.
pub fn nice_size_ceiling(kib: f32) -> f32 {
    let mut unit = 1.0f32;
    while kib / unit >= 1024.0 {
        unit *= 1024.0;
    }
    let n = nice_ceiling(kib / unit);
    // 1000 KiB would read oddly; go to the next unit instead.
    if n >= 1000.0 { unit * 1024.0 } else { n * unit }
}

/// Split a line into runs of consecutive present values.
pub fn segments(points: &[(u64, Option<f32>)], max_step_ns: u64) -> Vec<Vec<(u64, f32)>> {
    let mut out: Vec<Vec<(u64, f32)>> = Vec::new();
    let mut current: Vec<(u64, f32)> = Vec::new();
    let mut last_ts: Option<u64> = None;
    for &(ts, v) in points {
        // No samples for a while (the monitor asleep, the host or network
        // down): a line straight across would pass for data.
        if last_ts.is_some_and(|t| ts.saturating_sub(t) > max_step_ns) && !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
        last_ts = Some(ts);
        match v {
            Some(v) => current.push((ts, v)),
            None if !current.is_empty() => out.push(std::mem::take(&mut current)),
            None => {}
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// The value of a line at the sample nearest `ts`.
pub fn value_at(points: &[(u64, Option<f32>)], ts: u64) -> Option<f32> {
    let i = points.partition_point(|(t, _)| *t < ts);
    let candidates = [i.checked_sub(1), Some(i)];
    candidates
        .into_iter()
        .flatten()
        .filter_map(|j| points.get(j))
        .min_by_key(|(t, _)| t.abs_diff(ts))
        .and_then(|(_, v)| *v)
}

pub fn format_value(metric: Metric, v: f32) -> String {
    match metric {
        Metric::Cpu | Metric::MemPct => format!("{v:.1}%"),
        Metric::Virt | Metric::Rss | Metric::Shr => format::bytes(v as f64 * 1024.0),
        Metric::Threads => format!("{v:.0}"),
    }
}

/// Where the chart was laid out last frame, so mouse positions can be
/// turned into times.
pub type ChartBounds = Rc<Cell<Option<Bounds<Pixels>>>>;

/// What to draw: `lines` over `[start_ns, end_ns]` scaled to `[0, y_max]`,
/// with an optional crosshair at `hover_ns`.
pub struct ChartSpec {
    /// Shared with the legend, which reads the same lines.
    pub lines: Rc<Vec<Line>>,
    pub start_ns: u64,
    pub end_ns: u64,
    /// Samples further apart than this aren't joined up.
    pub max_step_ns: u64,
    pub y_max: f32,
    pub hover_ns: Option<u64>,
    /// A time to mark with a vertical line (the selected log line), and its colour.
    pub mark: Option<(u64, Hsla)>,
    pub grid: Hsla,
    pub crosshair: Hsla,
}

/// Paint a chart; its bounds are written to `bounds_out` for hit testing.
pub fn chart(spec: ChartSpec, bounds_out: ChartBounds) -> impl IntoElement {
    let ChartSpec {
        lines,
        start_ns,
        end_ns,
        max_step_ns,
        y_max,
        hover_ns,
        mark,
        grid,
        crosshair,
    } = spec;
    canvas(
        move |bounds, _, _| bounds_out.set(Some(bounds)),
        move |bounds, (), window, _| {
            let span = end_ns.saturating_sub(start_ns).max(1) as f32;
            let x = |ts: u64| {
                bounds.origin.x
                    + bounds.size.width * (ts.saturating_sub(start_ns) as f32 / span).min(1.0)
            };
            let y =
                |v: f32| bounds.origin.y + bounds.size.height * (1.0 - (v / y_max).clamp(0.0, 1.0));

            let (left, right) = (bounds.origin.x, bounds.origin.x + bounds.size.width);
            let (top, bottom) = (bounds.origin.y, bounds.origin.y + bounds.size.height);
            for frac in [0.0, 0.5, 1.0] {
                let gy = top + bounds.size.height * frac;
                stroke(window, [point(left, gy), point(right, gy)], px(1.), grid);
            }

            for line in lines.iter() {
                for seg in segments(&line.points, max_step_ns) {
                    if let [(ts, v)] = seg[..] {
                        // A lone sample between gaps: draw a dot.
                        window.paint_quad(fill(
                            Bounds::centered_at(point(x(ts), y(v)), size(px(3.), px(3.))),
                            line.color,
                        ));
                        continue;
                    }
                    let points = seg.iter().map(|&(ts, v)| point(x(ts), y(v)));
                    stroke(window, points, px(1.5), line.color);
                }
            }

            if let Some((m, color)) = mark
                && (start_ns..=end_ns).contains(&m)
            {
                let mx = x(m);
                stroke(window, [point(mx, top), point(mx, bottom)], px(2.), color);
            }

            if let Some(h) = hover_ns {
                let hx = x(h);
                stroke(
                    window,
                    [point(hx, top), point(hx, bottom)],
                    px(1.),
                    crosshair,
                );
                for line in lines.iter() {
                    if let Some(v) = value_at(&line.points, h) {
                        window.paint_quad(fill(
                            Bounds::centered_at(point(hx, y(v)), size(px(6.), px(6.))),
                            line.color,
                        ));
                    }
                }
            }
        },
    )
    .size_full()
}

#[cfg(test)]
mod tests {
    // Explicit imports: the gpui glob would shadow `#[test]`.
    use super::{Line, LineCache, nice_ceiling, nice_size_ceiling, segments, value_at, y_max};
    use gpui_kit::hsla;
    use std::collections::VecDeque;
    use sysmon_model::Metric;
    use sysmon_model::SeriesTarget;
    use sysmon_model::series::{ProcFrame, ProcPoint, UNKNOWN};
    use sysmon_proto::ProcKey;

    /// Sample `ts` of a tree 1 ─ 2 ─ 3, with %CPU varying by sample.
    fn frame(ts: u64) -> ProcFrame {
        let p = |pid, ppid| ProcPoint {
            key: ProcKey { pid, starttime: 0 },
            ppid,
            cpu_pct: (ts % 7) as f32 + pid as f32,
            rss_kib: 1,
            virt_kib: UNKNOWN,
            shr_kib: UNKNOWN,
            threads: 1,
        };
        ProcFrame {
            ts_unix_ns: ts,
            mem_total_kib: 100,
            procs: vec![p(1, 0), p(2, 1), p(3, 2)],
            threads: vec![],
        }
    }

    #[test]
    fn cached_lines_match_fresh_ones_as_the_history_moves() {
        let target = SeriesTarget::Subtree(ProcKey {
            pid: 1,
            starttime: 0,
        });
        let fresh = |h: &VecDeque<ProcFrame>, since| -> Vec<_> {
            sysmon_model::series::series(h.iter(), target, Metric::Cpu)
                .into_iter()
                .filter(|p| p.0 >= since)
                .collect()
        };
        let mut cache = LineCache::default();
        let mut h: VecDeque<ProcFrame> = (10..20).map(frame).collect();
        let mut check = |h: &VecDeque<ProcFrame>, since| {
            assert_eq!(
                cache.line(1, h, target, Metric::Cpu, since),
                fresh(h, since)
            );
        };
        check(&h, 0);
        check(&h, 15);
        // New samples arrive and old ones leave, as in the ring buffer.
        for ts in 20..30 {
            h.push_back(frame(ts));
            h.pop_front();
            check(&h, 0);
        }
        // Cleared after a clock step, then filled again.
        h.clear();
        check(&h, 0);
        h.extend((100..105).map(frame));
        check(&h, 0);
        // Rebuilt with different samples covering the cached time.
        h = (98..106).map(frame).collect();
        check(&h, 0);
        // A different metric or target is its own line.
        assert_eq!(
            cache
                .line(
                    2,
                    &h,
                    SeriesTarget::Process(ProcKey {
                        pid: 3,
                        starttime: 0
                    }),
                    Metric::Cpu,
                    0
                )
                .len(),
            h.len()
        );
    }

    #[test]
    fn nice_numbers() {
        assert_eq!(nice_ceiling(0.0), 1.0);
        assert_eq!(nice_ceiling(3.0), 5.0);
        assert_eq!(nice_ceiling(100.0), 100.0);
        assert_eq!(nice_ceiling(101.0), 200.0);
        assert_eq!(nice_ceiling(0.12), 0.2);
        assert_eq!(nice_ceiling(7300.0), 10_000.0);
    }

    #[test]
    fn size_axis_uses_binary_units() {
        const MIB: f32 = 1024.0;
        assert_eq!(nice_size_ceiling(300.0 * MIB), 500.0 * MIB);
        assert_eq!(nice_size_ceiling(1.5 * MIB * 1024.0), 2.0 * MIB * 1024.0);
        assert_eq!(nice_size_ceiling(900.0 * MIB), MIB * 1024.0);
        assert_eq!(nice_size_ceiling(3.0), 5.0);
    }

    #[test]
    fn cpu_axis_fits_the_lines() {
        let line = |v: f32| Line {
            color: hsla(0., 0., 0., 1.),
            points: vec![(0, Some(v))],
        };
        assert_eq!(y_max(Metric::Cpu, &[line(3.2)]), 5.0);
        assert_eq!(y_max(Metric::Cpu, &[line(12.0)]), 20.0);
        assert_eq!(y_max(Metric::Cpu, &[line(350.0)]), 500.0);
        assert_eq!(y_max(Metric::Cpu, &[line(0.1)]), 1.0, "at least 1 %");
    }

    #[test]
    fn gaps_split_lines() {
        let pts = [
            (1, Some(1.0)),
            (2, Some(2.0)),
            (3, None),
            (4, Some(4.0)),
            (5, None),
            (6, None),
        ];
        assert_eq!(
            segments(&pts, u64::MAX),
            [vec![(1, 1.0), (2, 2.0)], vec![(4, 4.0)]]
        );
        assert_eq!(value_at(&pts, 2), Some(2.0));
        assert_eq!(value_at(&pts, 4), Some(4.0));
        assert_eq!(value_at(&pts, 3), None, "nearest sample is a gap");
        assert_eq!(value_at(&pts, 100), None);
    }

    #[test]
    fn time_gaps_split_lines_too() {
        let s = 1_000_000_000u64;
        // 1 s samples, then 3 s apart (a couple lost), then a 3-minute gap.
        let pts = [
            (s, Some(1.0)),
            (2 * s, Some(2.0)),
            (5 * s, Some(5.0)),
            (185 * s, Some(9.0)),
            (186 * s, Some(8.0)),
        ];
        assert_eq!(
            segments(&pts, 3 * s),
            [
                vec![(s, 1.0), (2 * s, 2.0), (5 * s, 5.0)],
                vec![(185 * s, 9.0), (186 * s, 8.0)]
            ]
        );
        // A gap in the values and in time together splits once.
        let pts = [(s, Some(1.0)), (2 * s, None), (100 * s, Some(3.0))];
        assert_eq!(
            segments(&pts, 3 * s),
            [vec![(s, 1.0)], vec![(100 * s, 3.0)]]
        );
    }
}
