#![forbid(unsafe_code)]

use std::env;
use std::fmt::Write as _;
use std::io::{self, IsTerminal, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const FRAME_INTERVAL: Duration = Duration::from_millis(55);
const CIPHER_INTERVAL: Duration = Duration::from_millis(18);
const MIN_INTERACTIVE_SPIN: Duration = Duration::from_millis(110);
const MIN_INTERACTIVE_BAR: Duration = Duration::from_millis(120);

const GRADIENT_8: [(u8, u8, u8); 8] = [
    (37, 99, 235),
    (29, 116, 232),
    (19, 134, 226),
    (11, 150, 218),
    (8, 162, 206),
    (8, 171, 184),
    (10, 173, 152),
    (13, 163, 112),
];

const BRAILLE_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const ASCII_FRAMES: [&str; 4] = ["|", "/", "-", "\\"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    None,
    Ansi16,
    TrueColor,
}

#[derive(Debug, Clone)]
pub struct Ui {
    stderr_tty: bool,
    stdout_tty: bool,
    json_mode: bool,
    no_anim: bool,
    color: ColorMode,
    utf8: bool,
    cols: usize,
    started_at: Instant,
}

impl Ui {
    pub fn detect(json_mode: bool, no_anim_flag: bool) -> Self {
        let term = env::var("TERM").unwrap_or_default();
        let is_dumb = term.eq_ignore_ascii_case("dumb");
        let stderr_tty = io::stderr().is_terminal() && !is_dumb;
        let stdout_tty = io::stdout().is_terminal() && !is_dumb;
        let no_anim_env =
            env::var_os("VIBESLAYER_NO_ANIM").is_some_and(|v| !v.is_empty() && v != "0");
        let no_anim = no_anim_flag || no_anim_env || !stderr_tty;

        let color = detect_color_mode(stderr_tty, is_dumb);
        let utf8 = detect_utf8();
        let cols = detect_cols();

        Self {
            stderr_tty,
            stdout_tty,
            json_mode,
            no_anim,
            color,
            utf8,
            cols,
            started_at: Instant::now(),
        }
    }

    /// Construct a deterministic `Ui` for unit tests without consulting process TTY/env.
    #[cfg(test)]
    pub fn for_test(
        stderr_tty: bool,
        stdout_tty: bool,
        json_mode: bool,
        no_anim: bool,
        color: ColorMode,
        utf8: bool,
        cols: usize,
    ) -> Self {
        Self {
            stderr_tty,
            stdout_tty,
            json_mode,
            no_anim,
            color,
            utf8,
            cols: cols.clamp(40, 200),
            started_at: Instant::now(),
        }
    }

    /// Human interactive mode for standard CLI commands (both stdout & stderr are TTY and not `--json`).
    pub fn is_pretty(&self) -> bool {
        !self.json_mode && self.stdout_tty && self.stderr_tty
    }

    /// Human interactive mode for long-running server commands (`serve`, `serve-3d`) that log to stderr.
    pub fn is_server_pretty(&self) -> bool {
        !self.json_mode && self.stderr_tty
    }

    /// Whether live animations (spinners, progress bars) should run on stderr.
    pub fn is_animated(&self) -> bool {
        !self.json_mode && self.stderr_tty && !self.no_anim
    }

    /// Whether transient animations should resolve into permanent rail rows on completion.
    pub fn persistent_rail(&self, server_mode: bool) -> bool {
        if server_mode {
            self.is_server_pretty()
        } else {
            self.is_pretty()
        }
    }

    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    pub fn bar_width(&self) -> usize {
        if self.cols < 72 {
            14
        } else if self.cols < 88 {
            20
        } else {
            24
        }
    }

    fn sym_top(&self) -> &'static str {
        if self.utf8 {
            "┌"
        } else {
            "+"
        }
    }
    fn sym_bar(&self) -> &'static str {
        if self.utf8 {
            "│"
        } else {
            "|"
        }
    }
    fn sym_tee(&self) -> &'static str {
        if self.utf8 {
            "├"
        } else {
            "+"
        }
    }
    fn sym_end(&self) -> &'static str {
        if self.utf8 {
            "└"
        } else {
            "+"
        }
    }
    fn sym_diam(&self) -> &'static str {
        if self.utf8 {
            "◆"
        } else {
            "*"
        }
    }
    fn sym_node(&self) -> &'static str {
        if self.utf8 {
            "◇"
        } else {
            "o"
        }
    }
    fn sym_ok(&self) -> &'static str {
        if self.utf8 {
            "✓"
        } else {
            "+"
        }
    }
    fn sym_err(&self) -> &'static str {
        if self.utf8 {
            "✗"
        } else {
            "x"
        }
    }
    fn sym_warn(&self) -> &'static str {
        "!"
    }
    pub fn dot(&self) -> &'static str {
        if self.utf8 {
            "·"
        } else {
            "-"
        }
    }
    pub fn ellip(&self) -> &'static str {
        if self.utf8 {
            "…"
        } else {
            "..."
        }
    }
    fn box_tr(&self) -> &'static str {
        if self.utf8 {
            "╮"
        } else {
            "+"
        }
    }
    fn box_br(&self) -> &'static str {
        if self.utf8 {
            "╯"
        } else {
            "+"
        }
    }
    fn box_h(&self) -> &'static str {
        if self.utf8 {
            "─"
        } else {
            "-"
        }
    }
    fn box_v(&self) -> &'static str {
        if self.utf8 {
            "│"
        } else {
            "|"
        }
    }
    fn bar_full(&self) -> &'static str {
        if self.utf8 {
            "━"
        } else {
            "="
        }
    }
    fn bar_tip(&self) -> &'static str {
        if self.utf8 {
            "╸"
        } else {
            ">"
        }
    }
    fn bar_empty(&self) -> &'static str {
        if self.utf8 {
            "─"
        } else {
            "-"
        }
    }

    fn spinner_frame(&self, idx: usize) -> &'static str {
        if self.utf8 {
            BRAILLE_FRAMES[idx % BRAILLE_FRAMES.len()]
        } else {
            ASCII_FRAMES[idx % ASCII_FRAMES.len()]
        }
    }

    fn c_reset(&self) -> &'static str {
        match self.color {
            ColorMode::None => "",
            _ => "\x1b[0m",
        }
    }
    fn c_bold(&self) -> &'static str {
        match self.color {
            ColorMode::None => "",
            _ => "\x1b[1m",
        }
    }
    fn c_dim(&self) -> &'static str {
        match self.color {
            ColorMode::None => "",
            _ => "\x1b[2m",
        }
    }
    fn c_rail(&self) -> &'static str {
        match self.color {
            ColorMode::TrueColor => "\x1b[38;2;100;116;139m",
            ColorMode::Ansi16 => "\x1b[2m",
            ColorMode::None => "",
        }
    }
    fn c_brand(&self) -> &'static str {
        match self.color {
            ColorMode::TrueColor => "\x1b[1;38;2;37;99;235m",
            ColorMode::Ansi16 => "\x1b[1;34m",
            ColorMode::None => "",
        }
    }
    fn c_cyan(&self) -> &'static str {
        match self.color {
            ColorMode::TrueColor => "\x1b[38;2;9;148;214m",
            ColorMode::Ansi16 => "\x1b[36m",
            ColorMode::None => "",
        }
    }
    fn c_cyan_b(&self) -> &'static str {
        match self.color {
            ColorMode::TrueColor => "\x1b[1;38;2;9;148;214m",
            ColorMode::Ansi16 => "\x1b[1;36m",
            ColorMode::None => "",
        }
    }
    fn c_green_b(&self) -> &'static str {
        match self.color {
            ColorMode::TrueColor => "\x1b[1;38;2;13;163;112m",
            ColorMode::Ansi16 => "\x1b[1;32m",
            ColorMode::None => "",
        }
    }
    fn c_yellow(&self) -> &'static str {
        match self.color {
            ColorMode::TrueColor => "\x1b[38;2;217;119;6m",
            ColorMode::Ansi16 => "\x1b[33m",
            ColorMode::None => "",
        }
    }
    fn c_yellow_b(&self) -> &'static str {
        match self.color {
            ColorMode::TrueColor => "\x1b[1;38;2;217;119;6m",
            ColorMode::Ansi16 => "\x1b[1;33m",
            ColorMode::None => "",
        }
    }
    fn c_red(&self) -> &'static str {
        match self.color {
            ColorMode::TrueColor => "\x1b[1;38;2;220;38;38m",
            ColorMode::Ansi16 => "\x1b[1;31m",
            ColorMode::None => "",
        }
    }

    pub fn bold(&self, s: &str) -> String {
        format!("{}{s}{}", self.c_bold(), self.c_reset())
    }
    pub fn dim(&self, s: &str) -> String {
        format!("{}{s}{}", self.c_dim(), self.c_reset())
    }
    pub fn cyan(&self, s: &str) -> String {
        format!("{}{s}{}", self.c_cyan(), self.c_reset())
    }
    pub fn cyan_bold(&self, s: &str) -> String {
        format!("{}{s}{}", self.c_cyan_b(), self.c_reset())
    }
    pub fn green_bold(&self, s: &str) -> String {
        format!("{}{s}{}", self.c_green_b(), self.c_reset())
    }
    pub fn yellow(&self, s: &str) -> String {
        format!("{}{s}{}", self.c_yellow(), self.c_reset())
    }
    pub fn red(&self, s: &str) -> String {
        format!("{}{s}{}", self.c_red(), self.c_reset())
    }

    fn write_stderr(&self, text: &str) {
        let mut err = io::stderr().lock();
        let _ = err.write_all(text.as_bytes());
        let _ = err.flush();
    }

    /// Render the VibeSlayer brand rail header with an optional brief cipher-decrypt intro.
    pub fn banner(&self, subtitle: &str, animate_cipher: bool, server_mode: bool) {
        if !self.persistent_rail(server_mode) {
            return;
        }
        self.write_stderr("\n");
        if animate_cipher && self.is_animated() && self.color != ColorMode::None {
            let word = "VibeSlayer";
            let glyphs = "0x7f3a9c4e";
            for i in 1..=word.len() {
                let clear = &word[..i];
                let rem = &glyphs[i..];
                let line = format!(
                    "\r\x1b[K  {}{}{}  {}{}{} {}{}{}{}{}{}  {}{}{}",
                    self.c_rail(),
                    self.sym_top(),
                    self.c_reset(),
                    self.c_brand(),
                    self.sym_diam(),
                    self.c_reset(),
                    self.c_bold(),
                    clear,
                    self.c_reset(),
                    self.c_cyan(),
                    rem,
                    self.c_reset(),
                    self.c_dim(),
                    subtitle,
                    self.c_reset(),
                );
                self.write_stderr(&line);
                thread::sleep(CIPHER_INTERVAL);
            }
            self.write_stderr("\n");
        } else {
            let line = format!(
                "  {}{}{}  {}{}{} {}VibeSlayer{}  {}{}{}\n",
                self.c_rail(),
                self.sym_top(),
                self.c_reset(),
                self.c_brand(),
                self.sym_diam(),
                self.c_reset(),
                self.c_bold(),
                self.c_reset(),
                self.c_dim(),
                subtitle,
                self.c_reset(),
            );
            self.write_stderr(&line);
        }
        self.rail_blank(server_mode);
    }

    pub fn rail_blank(&self, server_mode: bool) {
        if !self.persistent_rail(server_mode) {
            return;
        }
        let line = format!("  {}{}{}\n", self.c_rail(), self.sym_bar(), self.c_reset());
        self.write_stderr(&line);
    }

    pub fn meta_first(&self, key: &str, val: &str, server_mode: bool) {
        if !self.persistent_rail(server_mode) {
            return;
        }
        let line = format!(
            "  {}{}{}  {}{:<10}{} {}\n",
            self.c_cyan(),
            self.sym_node(),
            self.c_reset(),
            self.c_dim(),
            key,
            self.c_reset(),
            val
        );
        self.write_stderr(&line);
    }

    pub fn meta(&self, key: &str, val: &str, server_mode: bool) {
        if !self.persistent_rail(server_mode) {
            return;
        }
        let line = format!(
            "  {}{}{}  {}{:<10}{} {}\n",
            self.c_rail(),
            self.sym_bar(),
            self.c_reset(),
            self.c_dim(),
            key,
            self.c_reset(),
            val
        );
        self.write_stderr(&line);
    }

    pub fn step_ok(&self, label: &str, detail: &str, server_mode: bool) {
        if !self.persistent_rail(server_mode) {
            return;
        }
        let line = format!(
            "  {}{}{}  {}{:<10}{} {}\n",
            self.c_green_b(),
            self.sym_ok(),
            self.c_reset(),
            self.c_bold(),
            label,
            self.c_reset(),
            detail
        );
        self.write_stderr(&line);
    }

    pub fn step_warn(&self, label: &str, detail: &str, server_mode: bool) {
        if !self.persistent_rail(server_mode) {
            return;
        }
        let line = format!(
            "  {}{}{}  {}{:<10}{} {}\n",
            self.c_yellow_b(),
            self.sym_warn(),
            self.c_reset(),
            self.c_bold(),
            label,
            self.c_reset(),
            detail
        );
        self.write_stderr(&line);
    }

    pub fn step_err(&self, label: &str, detail: &str, server_mode: bool) {
        if !self.persistent_rail(server_mode) {
            return;
        }
        let line = format!(
            "  {}{}{}  {}{:<10}{} {}\n",
            self.c_red(),
            self.sym_err(),
            self.c_reset(),
            self.c_bold(),
            label,
            self.c_reset(),
            detail
        );
        self.write_stderr(&line);
    }

    /// Print a seamless `@clack/prompts` inline-titled rail note card (`◇  Title ───╮ ... ├────╯`).
    /// Each row is `(plain_text_for_width, styled_text)`.
    pub fn rail_note(&self, title: &str, rows: &[(String, String)], server_mode: bool) {
        if !self.persistent_rail(server_mode) {
            return;
        }
        let out = self.format_rail_note(title, rows);
        self.write_stderr(&out);
    }

    pub fn format_rail_note(&self, title: &str, rows: &[(String, String)]) -> String {
        let max_w = self.cols.saturating_sub(6).max(36);
        let longest = rows
            .iter()
            .map(|(plain, _)| plain.chars().count())
            .max()
            .unwrap_or(0);
        let box_w = longest
            .saturating_add(5)
            .max(title.chars().count().saturating_add(8))
            .clamp(48, 76)
            .min(max_w)
            .max(36);

        let mut out = String::new();
        let tlen = title.chars().count();
        let top_dash = box_w.saturating_sub(tlen + 4).max(2);
        let _ = writeln!(
            out,
            "  {}{}{}  {}{}{} {}{}{}{}",
            self.c_cyan(),
            self.sym_node(),
            self.c_reset(),
            self.c_bold(),
            title,
            self.c_reset(),
            self.c_rail(),
            self.box_h().repeat(top_dash),
            self.box_tr(),
            self.c_reset(),
        );
        let inner_blank = " ".repeat(box_w.saturating_sub(1));
        let _ = writeln!(
            out,
            "  {}{}{}{}{}{}{}",
            self.c_rail(),
            self.sym_bar(),
            self.c_reset(),
            inner_blank,
            self.c_rail(),
            self.box_v(),
            self.c_reset(),
        );
        for (plain, styled) in rows {
            let plen = plain.chars().count();
            if plen + 4 > box_w {
                let _ = writeln!(
                    out,
                    "  {}{}{}  {}",
                    self.c_rail(),
                    self.sym_bar(),
                    self.c_reset(),
                    styled
                );
            } else {
                let pad = " ".repeat(box_w - 4 - plen);
                let _ = writeln!(
                    out,
                    "  {}{}{}  {}{} {}{}{}",
                    self.c_rail(),
                    self.sym_bar(),
                    self.c_reset(),
                    styled,
                    pad,
                    self.c_rail(),
                    self.box_v(),
                    self.c_reset(),
                );
            }
        }
        let _ = writeln!(
            out,
            "  {}{}{}{}{}{}{}",
            self.c_rail(),
            self.sym_bar(),
            self.c_reset(),
            inner_blank,
            self.c_rail(),
            self.box_v(),
            self.c_reset(),
        );
        let _ = writeln!(
            out,
            "  {}{}{}{}{}",
            self.c_rail(),
            self.sym_tee(),
            self.box_h().repeat(box_w.saturating_sub(1)),
            self.box_br(),
            self.c_reset(),
        );
        out
    }

    /// Print an unwrapped rail line (useful for long copy-pasteable tokens without a right border).
    pub fn rail_line(&self, text: &str, server_mode: bool) {
        if !self.persistent_rail(server_mode) {
            return;
        }
        let line = format!(
            "  {}{}{}  {text}\n",
            self.c_rail(),
            self.sym_bar(),
            self.c_reset()
        );
        self.write_stderr(&line);
    }

    pub fn done(&self, note: &str, server_mode: bool) {
        if !self.persistent_rail(server_mode) {
            return;
        }
        self.rail_blank(server_mode);
        let elapsed = fmt_duration(self.elapsed());
        let line = if note.is_empty() {
            format!(
                "  {}{}{}  {}Done{} {}{} {}{}\n\n",
                self.c_rail(),
                self.sym_end(),
                self.c_reset(),
                self.c_green_b(),
                self.c_reset(),
                self.c_dim(),
                self.dot(),
                elapsed,
                self.c_reset(),
            )
        } else {
            format!(
                "  {}{}{}  {}Done{} {}{} {} {} {}{}\n\n",
                self.c_rail(),
                self.sym_end(),
                self.c_reset(),
                self.c_green_b(),
                self.c_reset(),
                self.c_dim(),
                self.dot(),
                note,
                self.dot(),
                elapsed,
                self.c_reset(),
            )
        };
        self.write_stderr(&line);
    }

    pub fn finish_error_detail(
        &self,
        code: u8,
        msg: &str,
        hint: Option<&str>,
        had_banner: bool,
        emit_json_error: bool,
    ) {
        if emit_json_error {
            let payload = match hint {
                Some(h) => serde_json::json!({
                    "ok": false,
                    "code": code,
                    "error": msg,
                    "hint": h,
                }),
                None => serde_json::json!({
                    "ok": false,
                    "code": code,
                    "error": msg,
                }),
            };
            eprintln!("{payload}");
        } else if self.stderr_tty && !self.json_mode {
            let mut out = String::new();
            if self.is_animated() {
                out.push_str("\r\x1b[K");
            }
            if !had_banner {
                out.push('\n');
            }
            let _ = writeln!(
                out,
                "  {}{}{}  {}{}{}",
                self.c_red(),
                self.sym_err(),
                self.c_reset(),
                self.c_bold(),
                msg,
                self.c_reset()
            );
            if let Some(h) = hint {
                let wrap_limit = self.cols.saturating_sub(14).max(24);
                for (idx, line) in wrap_words(h, wrap_limit).into_iter().enumerate() {
                    let prefix = if idx == 0 { "hint: " } else { "      " };
                    let _ = writeln!(
                        out,
                        "  {}{}{}  {}{}{}{}",
                        self.c_rail(),
                        self.sym_bar(),
                        self.c_reset(),
                        self.c_dim(),
                        prefix,
                        line,
                        self.c_reset()
                    );
                }
            }
            let _ = writeln!(
                out,
                "  {}{}{}\n",
                self.c_rail(),
                self.sym_end(),
                self.c_reset()
            );
            self.write_stderr(&out);
        } else {
            eprintln!("error: {msg}");
            if let Some(h) = hint {
                eprintln!("hint: {h}");
            }
        }
    }

    /// Render an 8-stop truecolor cobalt-to-emerald gradient progress bar.
    pub fn render_bar(&self, width: usize, fill: usize, has_tip: bool) -> String {
        let fill = fill.min(width);
        let mut empty = width.saturating_sub(fill);
        let tip = has_tip && empty > 0;
        if tip {
            empty -= 1;
        }

        let bf = self.bar_full();
        let bt = self.bar_tip();
        let be = self.bar_empty();
        let mut out = String::with_capacity(width * 22);

        if self.color == ColorMode::TrueColor {
            let denom = width.saturating_sub(1).max(1);
            for i in 0..fill {
                let idx = ((i * 7) / denom).min(7);
                let (r, g, b) = GRADIENT_8[idx];
                let _ = write!(out, "\x1b[38;2;{r};{g};{b}m{bf}");
            }
            if tip {
                let idx = ((fill * 7) / denom).min(7);
                let (r, g, b) = GRADIENT_8[idx];
                let _ = write!(out, "\x1b[38;2;{r};{g};{b}m{bt}");
            }
            if empty > 0 {
                out.push_str("\x1b[38;2;100;116;139m");
                for _ in 0..empty {
                    out.push_str(be);
                }
            }
            out.push_str("\x1b[0m");
        } else {
            out.push_str(self.c_cyan());
            for _ in 0..fill {
                out.push_str(bf);
            }
            if tip {
                out.push_str(bt);
            }
            if empty > 0 {
                out.push_str(self.c_rail());
                for _ in 0..empty {
                    out.push_str(be);
                }
            }
            out.push_str(self.c_reset());
        }
        out
    }

    /// Indeterminate bouncing comet bar while waiting on unknown-length computation.
    pub fn render_pulse_bar(&self, width: usize, frame: usize) -> String {
        let span = 5.min(width);
        let max_pos = width.saturating_sub(span);
        let cycle = (max_pos * 2).max(1);
        let raw = frame % cycle;
        let pos = if raw > max_pos { cycle - raw } else { raw };
        let right = width.saturating_sub(pos + span);
        format!(
            "{}{}{}{}{}{}{}",
            self.c_rail(),
            self.bar_empty().repeat(pos),
            self.c_cyan_b(),
            self.bar_full().repeat(span),
            self.c_rail(),
            self.bar_empty().repeat(right),
            self.c_reset(),
        )
    }

    pub fn spinner(&self, label: &str, message: &str, server_mode: bool) -> Spinner {
        Spinner::spawn(self.clone(), label, message, false, server_mode)
    }

    pub fn pulse_spinner(&self, label: &str, message: &str, server_mode: bool) -> Spinner {
        Spinner::spawn(self.clone(), label, message, true, server_mode)
    }

    pub fn progress_bytes(&self, label: &str, total: u64, server_mode: bool) -> ProgressBar {
        ProgressBar::spawn(self.clone(), label, total, ProgressKind::Bytes, server_mode)
    }

    pub fn progress_items(
        &self,
        label: &str,
        total: u64,
        unit: &'static str,
        server_mode: bool,
    ) -> ProgressBar {
        ProgressBar::spawn(
            self.clone(),
            label,
            total,
            ProgressKind::Items(unit),
            server_mode,
        )
    }
}

/// RAII background Braille spinner (optionally paired with a bouncing comet bar).
/// Always stops cleanly and clears its line on `Drop`, even on early `?` error returns.
pub struct Spinner {
    ui: Ui,
    label: String,
    persistent_rail: bool,
    server_mode: bool,
    started: Instant,
    detail: Arc<Mutex<String>>,
    stop_pair: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
    finished: bool,
}

impl Spinner {
    fn spawn(ui: Ui, label: &str, message: &str, with_pulse: bool, server_mode: bool) -> Self {
        let persistent_rail = ui.persistent_rail(server_mode);
        let detail = Arc::new(Mutex::new(message.to_string()));
        let stop_pair = Arc::new((Mutex::new(false), Condvar::new()));

        let handle = if ui.is_animated() {
            let t_ui = ui.clone();
            let t_label = label.to_string();
            let t_detail = Arc::clone(&detail);
            let t_stop = Arc::clone(&stop_pair);
            Some(thread::spawn(move || {
                let mut idx = 0usize;
                let (lock, cvar) = &*t_stop;
                loop {
                    let msg = t_detail.lock().map(|g| g.clone()).unwrap_or_default();
                    let frame = t_ui.spinner_frame(idx);
                    let line = if with_pulse {
                        let bw = t_ui.bar_width().min(18);
                        let pulse = t_ui.render_pulse_bar(bw, idx);
                        let budget = t_ui.cols.saturating_sub(18 + bw).max(8);
                        let short = truncate_end(&msg, budget, t_ui.ellip());
                        format!(
                            "\r\x1b[K  {}{}{}  {}{:<10}{} {}  {}{}{}",
                            t_ui.c_cyan_b(),
                            frame,
                            t_ui.c_reset(),
                            t_ui.c_bold(),
                            t_label,
                            t_ui.c_reset(),
                            pulse,
                            t_ui.c_dim(),
                            short,
                            t_ui.c_reset(),
                        )
                    } else {
                        let budget = t_ui.cols.saturating_sub(17).max(10);
                        let short = truncate_end(&msg, budget, t_ui.ellip());
                        format!(
                            "\r\x1b[K  {}{}{}  {}{:<10}{} {}{}{}",
                            t_ui.c_cyan_b(),
                            frame,
                            t_ui.c_reset(),
                            t_ui.c_bold(),
                            t_label,
                            t_ui.c_reset(),
                            t_ui.c_dim(),
                            short,
                            t_ui.c_reset(),
                        )
                    };
                    t_ui.write_stderr(&line);
                    idx = idx.wrapping_add(1);

                    let Ok(guard) = lock.lock() else {
                        break;
                    };
                    if *guard {
                        break;
                    }
                    let Ok((after, _)) =
                        cvar.wait_timeout_while(guard, FRAME_INTERVAL, |done| !*done)
                    else {
                        break;
                    };
                    if *after {
                        break;
                    }
                }
            }))
        } else {
            None
        };

        Self {
            ui,
            label: label.to_string(),
            persistent_rail,
            server_mode,
            started: Instant::now(),
            detail,
            stop_pair,
            handle,
            finished: false,
        }
    }

    pub fn set_message(&self, msg: impl Into<String>) {
        if let Ok(mut g) = self.detail.lock() {
            *g = msg.into();
        }
    }

    fn stop_and_clear(&mut self, honor_min_display: bool) {
        if self.finished {
            return;
        }
        self.finished = true;
        if honor_min_display && self.persistent_rail && self.handle.is_some() {
            let elapsed = self.started.elapsed();
            if elapsed < MIN_INTERACTIVE_SPIN {
                thread::sleep(MIN_INTERACTIVE_SPIN - elapsed);
            }
        }
        let (lock, cvar) = &*self.stop_pair;
        if let Ok(mut g) = lock.lock() {
            *g = true;
            cvar.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
            self.ui.write_stderr("\r\x1b[K");
        }
    }

    pub fn finish_ok(mut self, detail: &str) {
        self.stop_and_clear(true);
        if self.persistent_rail {
            self.ui.step_ok(&self.label, detail, self.server_mode);
        }
    }

    pub fn finish_warn(mut self, detail: &str) {
        self.stop_and_clear(true);
        if self.persistent_rail {
            self.ui.step_warn(&self.label, detail, self.server_mode);
        }
    }

    pub fn finish_err(mut self, detail: &str) {
        self.stop_and_clear(false);
        if self.persistent_rail {
            self.ui.step_err(&self.label, detail, self.server_mode);
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop_and_clear(false);
    }
}

#[derive(Clone, Copy)]
enum ProgressKind {
    Bytes,
    Items(&'static str),
}

/// RAII live streaming progress bar backed by `AtomicU64` counters.
pub struct ProgressBar {
    ui: Ui,
    label: String,
    kind: ProgressKind,
    persistent_rail: bool,
    server_mode: bool,
    started: Instant,
    current: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
    hint: Arc<Mutex<String>>,
    stop_pair: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
    finished: bool,
}

impl ProgressBar {
    fn spawn(ui: Ui, label: &str, total_val: u64, kind: ProgressKind, server_mode: bool) -> Self {
        let persistent_rail = ui.persistent_rail(server_mode);
        let current = Arc::new(AtomicU64::new(0));
        let total = Arc::new(AtomicU64::new(total_val));
        let hint = Arc::new(Mutex::new(String::new()));
        let stop_pair = Arc::new((Mutex::new(false), Condvar::new()));
        let started = Instant::now();

        let handle = if ui.is_animated() {
            let t_ui = ui.clone();
            let t_label = label.to_string();
            let t_cur = Arc::clone(&current);
            let t_tot = Arc::clone(&total);
            let t_hint = Arc::clone(&hint);
            let t_stop = Arc::clone(&stop_pair);
            Some(thread::spawn(move || {
                let mut idx = 0usize;
                let (lock, cvar) = &*t_stop;
                let bar_w = t_ui.bar_width();
                loop {
                    let cur = t_cur.load(Ordering::Relaxed);
                    let tot = t_tot.load(Ordering::Relaxed);
                    let frame = t_ui.spinner_frame(idx);
                    let line = if tot > 0 && cur > 0 {
                        let clamped = cur.min(tot);
                        let pct = ((clamped.saturating_mul(100)) / tot).min(100);
                        let fill = ((clamped.saturating_mul(bar_w as u64)) / tot) as usize;
                        let bar = t_ui.render_bar(bar_w, fill, fill < bar_w);
                        let suffix = match kind {
                            ProgressKind::Bytes => {
                                let el = started.elapsed();
                                let spd = if el >= Duration::from_millis(120)
                                    && t_ui.cols >= 80
                                    && cur >= 64 * 1024
                                {
                                    format!(" {} {}", t_ui.dot(), fmt_speed(cur, el))
                                } else {
                                    String::new()
                                };
                                format!("{} / {}{}", human_bytes(clamped), human_bytes(tot), spd)
                            }
                            ProgressKind::Items(unit) => {
                                let hint_str = t_hint.lock().map(|g| g.clone()).unwrap_or_default();
                                if !hint_str.is_empty() && t_ui.cols >= 84 {
                                    let budget = t_ui.cols.saturating_sub(38 + bar_w).max(8);
                                    format!(
                                        "{clamped}/{tot} {unit} {} {}",
                                        t_ui.dot(),
                                        truncate_middle(&hint_str, budget, t_ui.ellip())
                                    )
                                } else {
                                    format!("{clamped}/{tot} {unit}")
                                }
                            }
                        };
                        format!(
                            "\r\x1b[K  {}{}{}  {}{:<10}{} {}  {}{:>3}%{}  {}{}{}",
                            t_ui.c_cyan_b(),
                            frame,
                            t_ui.c_reset(),
                            t_ui.c_bold(),
                            t_label,
                            t_ui.c_reset(),
                            bar,
                            t_ui.c_cyan_b(),
                            pct,
                            t_ui.c_reset(),
                            t_ui.c_dim(),
                            suffix,
                            t_ui.c_reset(),
                        )
                    } else {
                        let pulse = t_ui.render_pulse_bar(bar_w, idx);
                        let hint_str = t_hint.lock().map(|g| g.clone()).unwrap_or_default();
                        let status = if hint_str.is_empty() {
                            format!("working{}", t_ui.ellip())
                        } else {
                            let budget = t_ui.cols.saturating_sub(20 + bar_w).max(10);
                            truncate_middle(&hint_str, budget, t_ui.ellip())
                        };
                        format!(
                            "\r\x1b[K  {}{}{}  {}{:<10}{} {}  {}{}{}",
                            t_ui.c_cyan_b(),
                            frame,
                            t_ui.c_reset(),
                            t_ui.c_bold(),
                            t_label,
                            t_ui.c_reset(),
                            pulse,
                            t_ui.c_dim(),
                            status,
                            t_ui.c_reset(),
                        )
                    };
                    t_ui.write_stderr(&line);
                    idx = idx.wrapping_add(1);

                    let Ok(guard) = lock.lock() else {
                        break;
                    };
                    if *guard {
                        break;
                    }
                    let Ok((after, _)) =
                        cvar.wait_timeout_while(guard, FRAME_INTERVAL, |done| !*done)
                    else {
                        break;
                    };
                    if *after {
                        break;
                    }
                }
            }))
        } else {
            None
        };

        Self {
            ui,
            label: label.to_string(),
            kind,
            persistent_rail,
            server_mode,
            started,
            current,
            total,
            hint,
            stop_pair,
            handle,
            finished: false,
        }
    }

    pub fn counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.current)
    }

    pub fn set_position(&self, pos: u64) {
        self.current.store(pos, Ordering::Relaxed);
    }

    pub fn set_total(&self, total: u64) {
        self.total.store(total, Ordering::Relaxed);
    }

    pub fn set_hint(&self, hint: impl Into<String>) {
        if let Ok(mut g) = self.hint.lock() {
            *g = hint.into();
        }
    }

    fn stop_worker(&mut self) {
        let (lock, cvar) = &*self.stop_pair;
        if let Ok(mut g) = lock.lock() {
            *g = true;
            cvar.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    /// Complete the bar at 100% and return the real elapsed work duration.
    pub fn finish_ok(mut self, summary_override: Option<String>) -> Duration {
        let real_elapsed = self.started.elapsed();
        if self.finished {
            return real_elapsed;
        }
        self.finished = true;
        let had_worker = self.handle.is_some();
        self.stop_worker();

        // For ultra-fast interactive runs (<120ms), sweep smoothly through 4 frames so the
        // 8-stop gradient bar feels alive without ever slowing non-TTY or large streaming jobs.
        let bar_w = self.ui.bar_width();
        if had_worker && self.persistent_rail && real_elapsed < MIN_INTERACTIVE_BAR {
            for (step_idx, pct) in [28usize, 58, 84, 100].iter().enumerate() {
                let fill = (bar_w * pct) / 100;
                let bar = self.ui.render_bar(bar_w, fill, *pct < 100);
                let frame = self.ui.spinner_frame(step_idx + 2);
                let line = format!(
                    "\r\x1b[K  {}{}{}  {}{:<10}{} {}  {}{:>3}%{}",
                    self.ui.c_cyan_b(),
                    frame,
                    self.ui.c_reset(),
                    self.ui.c_bold(),
                    self.label,
                    self.ui.c_reset(),
                    bar,
                    self.ui.c_cyan_b(),
                    pct,
                    self.ui.c_reset(),
                );
                self.ui.write_stderr(&line);
                thread::sleep(Duration::from_millis(28));
            }
        }

        if had_worker {
            self.ui.write_stderr("\r\x1b[K");
        }

        if self.persistent_rail {
            let full_bar = self.ui.render_bar(bar_w, bar_w, false);
            let metric = summary_override.unwrap_or_else(|| match self.kind {
                ProgressKind::Bytes => {
                    let bytes = self
                        .current
                        .load(Ordering::Relaxed)
                        .max(self.total.load(Ordering::Relaxed));
                    if bytes >= 64 * 1024 {
                        format!(
                            "{} {} {}",
                            human_bytes(bytes),
                            self.ui.dot(),
                            fmt_speed(bytes, real_elapsed)
                        )
                    } else {
                        format!(
                            "{} {} {}",
                            human_bytes(bytes),
                            self.ui.dot(),
                            fmt_duration(real_elapsed)
                        )
                    }
                }
                ProgressKind::Items(unit) => {
                    let count = self
                        .current
                        .load(Ordering::Relaxed)
                        .max(self.total.load(Ordering::Relaxed));
                    format!(
                        "{count} {unit} {} {}",
                        self.ui.dot(),
                        fmt_duration(real_elapsed)
                    )
                }
            });
            let detail = format!(
                "{full_bar}  {}  {}",
                self.ui.green_bold("100%"),
                self.ui.dim(&metric)
            );
            self.ui.step_ok(&self.label, &detail, self.server_mode);
        }
        real_elapsed
    }

    pub fn finish_warn(mut self, summary: String) -> Duration {
        let real_elapsed = self.started.elapsed();
        if self.finished {
            return real_elapsed;
        }
        self.finished = true;
        let had_worker = self.handle.is_some();
        self.stop_worker();
        if had_worker {
            self.ui.write_stderr("\r\x1b[K");
        }
        if self.persistent_rail {
            let bar_w = self.ui.bar_width();
            let full_bar = self.ui.render_bar(bar_w, bar_w, false);
            let detail = format!(
                "{full_bar}  {}  {}",
                self.ui.yellow("100%"),
                self.ui.dim(&summary)
            );
            self.ui.step_warn(&self.label, &detail, self.server_mode);
        }
        real_elapsed
    }
}

impl Drop for ProgressBar {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            let had_worker = self.handle.is_some();
            self.stop_worker();
            if had_worker {
                self.ui.write_stderr("\r\x1b[K");
            }
        }
    }
}

/// Zero-overhead pure-safe `Read` adapter that updates a `ProgressBar`'s byte counter.
pub struct ProgressReader<R> {
    inner: R,
    counter: Arc<AtomicU64>,
}

impl<R> ProgressReader<R> {
    pub fn new(inner: R, counter: Arc<AtomicU64>) -> Self {
        Self { inner, counter }
    }
}

impl<R: Read> Read for ProgressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.counter.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

pub fn human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= 10.0 * KIB {
        format!("{:.0} KiB", b / KIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn fmt_speed(bytes: u64, elapsed: Duration) -> String {
    let secs = elapsed.as_secs_f64().max(0.001);
    let bps = (bytes as f64) / secs;
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bps >= GIB {
        format!("{:.2} GiB/s", bps / GIB)
    } else if bps >= MIB {
        format!("{:.1} MiB/s", bps / MIB)
    } else if bps >= KIB {
        format!("{:.0} KiB/s", bps / KIB)
    } else {
        format!("{:.0} B/s", bps)
    }
}

pub fn fmt_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if ms == 0 {
        "<1ms".to_string()
    } else if ms < 1000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", d.as_secs_f64())
    }
}

pub fn wrap_words(s: &str, max_width: usize) -> Vec<String> {
    let limit = max_width.max(12);
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut cur_len = 0usize;
    for word in s.split_whitespace() {
        let wlen = word.chars().count();
        if cur_len == 0 {
            cur.push_str(word);
            cur_len = wlen;
        } else if cur_len + 1 + wlen <= limit {
            cur.push(' ');
            cur.push_str(word);
            cur_len += 1 + wlen;
        } else {
            lines.push(cur);
            cur = word.to_string();
            cur_len = wlen;
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

pub fn truncate_end(s: &str, max_chars: usize, ellip: &str) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let elen = ellip.chars().count();
    if max_chars <= elen {
        return ellip.chars().take(max_chars).collect();
    }
    let keep = max_chars - elen;
    let mut out: String = s.chars().take(keep).collect();
    out.push_str(ellip);
    out
}

pub fn truncate_middle(s: &str, max_chars: usize, ellip: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    let elen = ellip.chars().count();
    if max_chars <= elen + 2 {
        return truncate_end(s, max_chars, ellip);
    }
    let avail = max_chars - elen;
    let left = avail / 2;
    let right = avail - left;
    let mut out = String::with_capacity(max_chars + 4);
    for ch in &chars[..left] {
        out.push(*ch);
    }
    out.push_str(ellip);
    for ch in &chars[chars.len() - right..] {
        out.push(*ch);
    }
    out
}

fn detect_color_mode(is_tty: bool, is_dumb: bool) -> ColorMode {
    if is_dumb {
        return ColorMode::None;
    }
    if env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return ColorMode::None;
    }
    let force = env::var("CLICOLOR_FORCE")
        .ok()
        .is_some_and(|v| !v.is_empty() && v != "0");
    if !is_tty && !force {
        return ColorMode::None;
    }

    let colorterm = env::var("COLORTERM")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if colorterm.contains("truecolor") || colorterm.contains("24bit") {
        return ColorMode::TrueColor;
    }

    if env::var_os("WT_SESSION").is_some() {
        return ColorMode::TrueColor;
    }

    let term_prog = env::var("TERM_PROGRAM")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if matches!(
        term_prog.as_str(),
        "iterm.app" | "wezterm" | "vscode" | "hyper" | "ghostty" | "alacritty" | "rio"
    ) {
        return ColorMode::TrueColor;
    }

    let term = env::var("TERM").unwrap_or_default().to_ascii_lowercase();
    if term.contains("direct")
        || term.contains("kitty")
        || term.contains("alacritty")
        || term.contains("ghostty")
        || term.contains("wezterm")
    {
        return ColorMode::TrueColor;
    }

    #[cfg(windows)]
    {
        let has_vt = force
            || env::var_os("ANSICON").is_some()
            || env::var("ConEmuANSI")
                .ok()
                .is_some_and(|v| v.eq_ignore_ascii_case("on"))
            || !term.is_empty()
            || !term_prog.is_empty();
        if !has_vt {
            return ColorMode::None;
        }
    }

    ColorMode::Ansi16
}

fn detect_utf8() -> bool {
    for var in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Ok(val) = env::var(var) {
            if !val.is_empty() {
                let lower = val.to_ascii_lowercase();
                return lower.contains("utf-8") || lower.contains("utf8");
            }
        }
    }
    #[cfg(windows)]
    {
        env::var_os("WT_SESSION").is_some() || env::var_os("TERM_PROGRAM").is_some()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn clamp_cols(cols: usize) -> Option<usize> {
    if cols >= 40 {
        Some(cols.min(200))
    } else {
        None
    }
}

fn detect_cols() -> usize {
    if let Some(env_cols) = env::var("COLUMNS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .and_then(clamp_cols)
    {
        return env_cols;
    }
    let tty_cols = terminal_size::terminal_size_of(io::stderr())
        .and_then(|(terminal_size::Width(w), _)| clamp_cols(usize::from(w)))
        .or_else(|| {
            terminal_size::terminal_size_of(io::stdout())
                .and_then(|(terminal_size::Width(w), _)| clamp_cols(usize::from(w)))
        });
    tty_cols.unwrap_or(80)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_bytes_and_speed_formatting() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(4096), "4.0 KiB");
        assert_eq!(human_bytes(24 * 1024), "24 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(human_bytes(2 * 1024 * 1024 * 1024), "2.00 GiB");
        assert_eq!(
            fmt_speed(100 * 1024 * 1024, Duration::from_secs(1)),
            "100.0 MiB/s"
        );
        assert_eq!(fmt_duration(Duration::from_micros(200)), "<1ms");
        assert_eq!(fmt_duration(Duration::from_millis(42)), "42ms");
        assert_eq!(fmt_duration(Duration::from_millis(1460)), "1.5s");
        assert_eq!(
            wrap_words("Stream server-rendered encrypted 3D frames", 22),
            vec!["Stream server-rendered", "encrypted 3D frames"]
        );
    }

    #[test]
    fn no_color_ascii_bar_and_note_contain_zero_ansi_escapes() {
        let ui = Ui::for_test(true, true, false, true, ColorMode::None, false, 72);
        let bar = ui.render_bar(16, 8, true);
        assert!(!bar.contains('\x1b'));
        assert_eq!(bar, "========>-------");

        let pulse = ui.render_pulse_bar(16, 3);
        assert!(!pulse.contains('\x1b'));
        assert_eq!(pulse.len(), 16);

        let note = ui.format_rail_note(
            "Summary",
            &[("Output  ./out.vsp3".into(), "Output  ./out.vsp3".into())],
        );
        assert!(!note.contains('\x1b'));
        assert!(note.contains("Summary"));
        assert!(note.contains("./out.vsp3"));
    }

    #[test]
    fn truecolor_bar_uses_gradient_and_resets() {
        let ui = Ui::for_test(true, true, false, true, ColorMode::TrueColor, true, 100);
        let bar = ui.render_bar(24, 24, false);
        assert!(bar.contains("\x1b[38;2;37;99;235m"));
        assert!(bar.contains("\x1b[38;2;13;163;112m"));
        assert!(bar.ends_with("\x1b[0m"));
    }

    #[test]
    fn json_mode_disables_pretty_and_animations() {
        let ui = Ui::for_test(true, true, true, false, ColorMode::TrueColor, true, 100);
        assert!(!ui.is_pretty());
        assert!(!ui.is_server_pretty());
        assert!(!ui.is_animated());

        // Piped stdout with interactive stderr must NOT enter pretty mode so stdout stays pure JSON/text.
        let piped = Ui::for_test(true, false, false, false, ColorMode::TrueColor, true, 100);
        assert!(!piped.is_pretty());
        assert!(piped.is_animated());
    }

    #[test]
    fn progress_reader_counts_exact_bytes() {
        let data = vec![0xABu8; 10_000];
        let counter = Arc::new(AtomicU64::new(0));
        let mut reader = ProgressReader::new(data.as_slice(), Arc::clone(&counter));
        let mut sink = Vec::new();
        let read_res = reader.read_to_end(&mut sink);
        assert!(read_res.is_ok());
        assert_eq!(sink.len(), 10_000);
        assert_eq!(counter.load(Ordering::Relaxed), 10_000);
    }

    #[test]
    fn truncate_helpers_respect_utf8_boundaries() {
        assert_eq!(truncate_end("abcdefghij", 6, "…"), "abcde…");
        assert_eq!(
            truncate_middle("src/very/deep/path/file.rs", 16, "…"),
            "src/ver…/file.rs"
        );
        assert_eq!(truncate_end("short", 10, "…"), "short");
    }

    #[test]
    fn spinner_and_progress_bar_drop_cleanly_when_disabled() {
        let ui = Ui::for_test(false, false, false, true, ColorMode::None, false, 80);
        let sp = ui.spinner("Check", "running", false);
        sp.set_message("almost done");
        sp.finish_ok("verified");

        let pb = ui.progress_bytes("Seal", 1024, false);
        pb.set_position(512);
        let _ = pb.finish_ok(None);
    }

    #[test]
    fn clamp_cols_enforces_sane_bounds() {
        assert_eq!(clamp_cols(0), None);
        assert_eq!(clamp_cols(39), None);
        assert_eq!(clamp_cols(40), Some(40));
        assert_eq!(clamp_cols(120), Some(120));
        assert_eq!(clamp_cols(400), Some(200));
    }
}
