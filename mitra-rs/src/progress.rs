//! Lightweight, zero-overhead live terminal progress bar with throughput and ETA.
//! Writes to `stderr` so `stdout` remains clean for scripting and piping.

use std::io::{self, Write};
use std::time::{Duration, Instant};

const BAR_WIDTH: usize = 24;
const REDRAW_INTERVAL: Duration = Duration::from_millis(80);

pub struct ProgressBar {
    label: String,
    total: u64,
    current: u64,
    enabled: bool,
    started: Instant,
    last_draw: Instant,
    drawn_once: bool,
}

impl ProgressBar {
    pub fn new(label: impl Into<String>, total: u64, enabled: bool) -> Self {
        let now = Instant::now();
        Self {
            label: label.into(),
            total,
            current: 0,
            enabled,
            started: now,
            last_draw: now.checked_sub(REDRAW_INTERVAL).unwrap_or(now),
            drawn_once: false,
        }
    }

    #[inline]
    pub fn inc(&mut self, delta: u64) {
        if !self.enabled {
            return;
        }
        self.current = self.current.saturating_add(delta);
        let now = Instant::now();
        if now.duration_since(self.last_draw) >= REDRAW_INTERVAL {
            self.draw(now, false);
            self.last_draw = now;
        }
    }

    pub fn finish(&mut self) {
        if !self.enabled {
            return;
        }
        self.current = self.total;
        self.draw(Instant::now(), true);
    }

    fn draw(&mut self, now: Instant, finished: bool) {
        let elapsed = now.duration_since(self.started).as_secs_f64();
        let pct = if self.total == 0 {
            100.0
        } else {
            ((self.current as f64 / self.total as f64) * 100.0).min(100.0)
        };
        let filled = ((pct / 100.0) * (BAR_WIDTH as f64)).round() as usize;
        let filled = filled.min(BAR_WIDTH);

        let mut bar = String::with_capacity(BAR_WIDTH * 3);
        for _ in 0..filled {
            bar.push('█');
        }
        for _ in filled..BAR_WIDTH {
            bar.push('░');
        }

        let rate = if elapsed > 0.001 {
            (self.current as f64) / elapsed
        } else {
            0.0
        };

        let tail = if finished {
            format!("done in {}", fmt_duration(elapsed))
        } else if rate > 1.0 && self.current < self.total {
            let rem_secs = ((self.total - self.current) as f64) / rate;
            format!("ETA {}", fmt_duration(rem_secs))
        } else {
            "ETA --".to_string()
        };

        let mut stderr = io::stderr().lock();
        let _ = write!(
            stderr,
            "\r{} [{}] {:5.1}% | {} / {} | {}/s | {}\x1b[K{}",
            self.label,
            bar,
            pct,
            fmt_bytes(self.current),
            fmt_bytes(self.total),
            fmt_bytes(rate as u64),
            tail,
            if finished { "\n" } else { "" }
        );
        let _ = stderr.flush();
        self.drawn_once = true;
    }
}

pub fn fmt_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{} B", bytes)
    }
}

pub fn fmt_duration(secs: f64) -> String {
    if secs < 1.0 {
        format!("{:.2}s", secs)
    } else if secs < 60.0 {
        format!("{:.1}s", secs)
    } else if secs < 3600.0 {
        let s = secs.round() as u64;
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        let s = secs.round() as u64;
        format!("{}h {:02}m {:02}s", s / 3600, (s % 3600) / 60, s % 60)
    }
}
