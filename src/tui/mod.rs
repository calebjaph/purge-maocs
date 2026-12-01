use std::collections::HashSet;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Gauge, List, ListItem, Paragraph, Row, Table, TableState, Wrap,
};
use ratatui::{Frame, Terminal};

use crate::Context;
use crate::config::Config;
use crate::engine::classifier::Candidate;
use crate::engine::cleaner::{self, CleanOptions, CleanOutcome};
use crate::engine::{self, ScanRequest};
use crate::error::{PurgeError, Result};
use crate::model::{CleanTarget, RiskLevel};
use crate::safety::SafetyPolicy;
use crate::safety::quarantine::QuarantineEngine;
use crate::storage::history::{History, QuarantineRecord};
use crate::util::bytes::format_bytes;
use crate::util::cancel::CancelToken;
use crate::util::time::{format_duration, format_local_rfc3339};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    DeepScan,
    SystemJunk,
    Developer,
    Applications,
    LargeFiles,
    Duplicates,
    Quarantine,
    History,
    Settings,
}

const PAGES: [(Page, &str, &str); 10] = [
    (Page::Overview, "01", "Overview"),
    (Page::DeepScan, "02", "Deep Scan"),
    (Page::SystemJunk, "03", "System Junk"),
    (Page::Developer, "04", "Developer Tools"),
    (Page::Applications, "05", "Applications"),
    (Page::LargeFiles, "06", "Large Files"),
    (Page::Duplicates, "07", "Duplicates"),
    (Page::Quarantine, "08", "Quarantine"),
    (Page::History, "09", "History"),
    (Page::Settings, "10", "Settings"),
];

impl Page {
    fn index(self) -> usize {
        PAGES
            .iter()
            .position(|(page, _, _)| *page == self)
            .unwrap_or(0)
    }

    fn next(self, backwards: bool) -> Self {
        let index = self.index();
        let next = if backwards {
            (index + PAGES.len() - 1) % PAGES.len()
        } else {
            (index + 1) % PAGES.len()
        };
        PAGES[next].0
    }

    fn title(self) -> &'static str {
        PAGES
            .iter()
            .find(|(page, _, _)| *page == self)
            .map_or("", |(_, _, title)| title)
    }
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum Modal {
    Details {
        title: String,
        lines: Vec<String>,
    },
    ConfirmClean {
        candidates: Vec<Candidate>,
        total: u64,
    },
    ConfirmRestore {
        record: QuarantineRecord,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobKind {
    Scan,
    Clean,
}

struct JobProgress {
    kind: JobKind,
    entries: AtomicU64,
    done: AtomicU64,
    total: AtomicU64,
    current: Mutex<String>,
    started: Instant,
}

impl JobProgress {
    fn new(kind: JobKind) -> Self {
        Self {
            kind,
            entries: AtomicU64::new(0),
            done: AtomicU64::new(0),
            total: AtomicU64::new(0),
            current: Mutex::new(String::new()),
            started: Instant::now(),
        }
    }

    fn set_current(&self, path: &str) {
        if let Ok(mut current) = self.current.lock() {
            *current = path.to_string();
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum BackgroundResult {
    Scan(std::result::Result<engine::ScanOutput, String>),
    Clean(std::result::Result<CleanOutcome, String>),
}

struct Job {
    progress: Arc<JobProgress>,
    cancel: CancelToken,
    receiver: Receiver<BackgroundResult>,
}

struct App {
    page: Page,
    deep_scan: bool,
    candidates: Vec<Candidate>,
    selected: HashSet<String>,
    table_state: TableState,
    quarantine: Vec<QuarantineRecord>,
    history: Vec<crate::storage::OperationRecord>,
    disk: Option<crate::platform::macos::filesystem::FsStats>,
    last_scan: Option<crate::engine::ScanReport>,
    allowed_roots: Vec<PathBuf>,
    modules: Vec<crate::modules::ModuleStatus>,
    modal: Option<Modal>,
    job: Option<Job>,
    status: String,
    search: String,
    search_input: bool,
    sort_by_size: bool,
    no_color: bool,
    quit_requested: bool,
}

pub fn dashboard_supported() -> bool {
    std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
}

pub fn run_dashboard(context: &Context) -> Result<u8> {
    if !dashboard_supported() {
        return Err(PurgeError::Unavailable(
            "the dashboard requires an interactive terminal".into(),
        ));
    }
    let mut app = App::new(context)?;
    let guard = TerminalGuard::enter()?;
    let mut terminal = new_terminal()?;
    let result = app.run(context, &mut terminal);
    drop(terminal);
    drop(guard);
    result
}

/// Standalone selection screen used by `purge clean --interactive`.
pub fn select_candidates(
    context: &Context,
    candidates: &[Candidate],
    _deep: bool,
) -> Result<Vec<Candidate>> {
    if !dashboard_supported() {
        return Err(PurgeError::Unavailable(
            "interactive selection requires a capable terminal".into(),
        ));
    }
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let guard = TerminalGuard::enter()?;
    let mut terminal = new_terminal()?;
    let mut selected = HashSet::new();
    let mut table_state = TableState::default();
    table_state.select(Some(0));
    let result = (|| -> Result<Vec<Candidate>> {
        loop {
            terminal
                .draw(|frame| {
                    draw_selector(frame, context, candidates, &selected, &mut table_state)
                })
                .map_err(|error| PurgeError::Message(error.to_string()))?;
            if !event::poll(Duration::from_millis(150))
                .map_err(|error| PurgeError::Message(error.to_string()))?
            {
                continue;
            }
            let Event::Key(key) =
                event::read().map_err(|error| PurgeError::Message(error.to_string()))?
            else {
                continue;
            };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => return Ok(Vec::new()),
                KeyCode::Enter => {
                    let chosen: Vec<Candidate> = candidates
                        .iter()
                        .filter(|candidate| selected.contains(&candidate.id))
                        .cloned()
                        .collect();
                    return Ok(chosen);
                }
                KeyCode::Char(' ') => {
                    if let Some(index) = table_state.selected()
                        && let Some(candidate) = candidates.get(index)
                    {
                        if selected.contains(&candidate.id) {
                            selected.remove(&candidate.id);
                        } else {
                            selected.insert(candidate.id.clone());
                        }
                    }
                }
                KeyCode::Char('a') => {
                    selected = candidates
                        .iter()
                        .map(|candidate| candidate.id.clone())
                        .collect();
                }
                KeyCode::Char('n') => selected.clear(),
                KeyCode::Down | KeyCode::Char('j') => {
                    let next = table_state.selected().unwrap_or(0).saturating_add(1);
                    table_state.select(Some(next.min(candidates.len().saturating_sub(1))));
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    let previous = table_state.selected().unwrap_or(0).saturating_sub(1);
                    table_state.select(Some(previous));
                }
                _ => {}
            }
        }
    })();
    drop(terminal);
    drop(guard);
    result
}

impl App {
    fn new(context: &Context) -> Result<Self> {
        let disk = crate::platform::macos::filesystem::statfs(std::path::Path::new("/")).ok();
        let last_scan = crate::commands::common::load_last_scan(&context.paths)
            .ok()
            .flatten();
        let candidates = last_scan
            .as_ref()
            .map(|scan| scan.candidates.clone())
            .unwrap_or_default();
        let quarantine = load_quarantine(context);
        let history = load_history(context);
        let allowed_roots = crate::modules::all_clean_roots(&context.paths.home, &context.config);
        let modules = crate::modules::module_statuses(&context.paths.home, &context.config);
        let status = if last_scan.is_some() {
            "Loaded the last scan. Press S to rescan.".to_string()
        } else {
            "No scan yet. Press S to scan authorized cleanup locations.".to_string()
        };
        Ok(Self {
            page: Page::Overview,
            deep_scan: false,
            candidates,
            selected: HashSet::new(),
            table_state: TableState::default(),
            quarantine,
            history,
            disk,
            last_scan,
            allowed_roots,
            modules,
            modal: None,
            job: None,
            status,
            search: String::new(),
            search_input: false,
            sort_by_size: true,
            no_color: !context.output.color,
            quit_requested: false,
        })
    }

    fn run(
        &mut self,
        context: &Context,
        terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    ) -> Result<u8> {
        loop {
            self.drain_background(context);
            if crate::cancel_token().is_cancelled() && self.request_quit() {
                return Ok(crate::error::exit::CANCELLED);
            }
            if self.quit_requested && self.job.is_none() {
                return Ok(0);
            }
            terminal
                .draw(|frame| self.draw(frame, context))
                .map_err(|error| PurgeError::Message(error.to_string()))?;
            if !event::poll(Duration::from_millis(150))
                .map_err(|error| PurgeError::Message(error.to_string()))?
            {
                continue;
            }
            let event = event::read().map_err(|error| PurgeError::Message(error.to_string()))?;
            let Event::Key(key) = event else {
                continue;
            };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                if self.request_quit() {
                    return Ok(0);
                }
                continue;
            }
            if self.search_input {
                self.handle_search_key(key);
                let len = self.visible_len();
                if len == 0 {
                    self.table_state.select(Some(0));
                } else if self.table_state.selected().unwrap_or(0) >= len {
                    self.table_state.select(Some(len - 1));
                }
                continue;
            }
            if self.modal.is_some() {
                if let Some(code) = self.handle_modal_key(key, context) {
                    return Ok(code);
                }
                continue;
            }
            match key.code {
                KeyCode::Char('q') => {
                    if self.request_quit() {
                        return Ok(0);
                    }
                }
                KeyCode::Tab => self.change_page(false),
                KeyCode::BackTab => self.change_page(true),
                KeyCode::Char('s') | KeyCode::Char('S') => self.start_scan(context),
                KeyCode::Char('c') | KeyCode::Char('C') => self.ask_clean(context),
                KeyCode::Char('d') | KeyCode::Char('D') | KeyCode::Enter => {
                    self.show_details(context)
                }
                KeyCode::Char('r') | KeyCode::Char('R') => self.ask_restore(context),
                KeyCode::Char(' ') => self.toggle_selection(),
                KeyCode::Char('a') | KeyCode::Char('A') => self.select_all(),
                KeyCode::Char('n') | KeyCode::Char('N') => self.selected.clear(),
                KeyCode::Char('o') | KeyCode::Char('O') => {
                    self.sort_by_size = !self.sort_by_size;
                    self.table_state.select(Some(0));
                }
                KeyCode::Char('/') => {
                    self.search_input = true;
                    self.search.clear();
                }
                KeyCode::Char('x') | KeyCode::Char('X') => {
                    if self.page == Page::DeepScan {
                        self.deep_scan = !self.deep_scan;
                        self.status =
                            format!("Deep scan: {}", if self.deep_scan { "on" } else { "off" });
                    }
                }
                KeyCode::Char('1') => self.page = Page::Overview,
                KeyCode::Char('2') => self.page = Page::DeepScan,
                KeyCode::Char('3') => self.page = Page::SystemJunk,
                KeyCode::Char('4') => self.page = Page::Developer,
                KeyCode::Char('5') => self.page = Page::Applications,
                KeyCode::Char('6') => self.page = Page::LargeFiles,
                KeyCode::Char('7') => self.page = Page::Duplicates,
                KeyCode::Char('8') => self.page = Page::Quarantine,
                KeyCode::Char('9') => self.page = Page::History,
                KeyCode::Char('0') => self.page = Page::Settings,
                KeyCode::Esc => {
                    self.search.clear();
                }
                KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
                KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
                KeyCode::PageDown => self.move_selection(10),
                KeyCode::PageUp => self.move_selection(-10),
                KeyCode::Home => self.table_state.select(Some(0)),
                KeyCode::End => {
                    let len = self.visible_len();
                    self.table_state.select(Some(len.saturating_sub(1)));
                }
                _ => {}
            }
        }
    }

    fn request_quit(&mut self) -> bool {
        match &self.job {
            Some(job) if job.progress.kind == JobKind::Clean => {
                job.cancel.cancel();
                self.quit_requested = true;
                self.status = "Cancelling cleanup after the current atomic step…".into();
                false
            }
            Some(job) => {
                job.cancel.cancel();
                true
            }
            None => true,
        }
    }

    fn handle_search_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.search_input = false;
                self.search.clear();
            }
            KeyCode::Enter => self.search_input = false,
            KeyCode::Backspace => {
                self.search.pop();
            }
            KeyCode::Char(character) => self.search.push(character),
            _ => {}
        }
    }

    fn handle_modal_key(&mut self, key: KeyEvent, context: &Context) -> Option<u8> {
        let modal = self.modal.take()?;
        match modal {
            Modal::Details { .. } => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    return None;
                }
                self.modal = Some(modal);
            }
            Modal::ConfirmClean { candidates, total } => {
                if matches!(
                    key.code,
                    KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter
                ) {
                    self.start_clean(context, candidates, total);
                } else if matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N')
                ) {
                    self.status = "Clean cancelled.".into();
                } else {
                    self.modal = Some(Modal::ConfirmClean { candidates, total });
                }
            }
            Modal::ConfirmRestore { record } => {
                if matches!(
                    key.code,
                    KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter
                ) {
                    self.restore(context, &record);
                } else if matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N')
                ) {
                    self.status = "Restore cancelled.".into();
                } else {
                    self.modal = Some(Modal::ConfirmRestore { record });
                }
            }
        }
        None
    }

    fn change_page(&mut self, backwards: bool) {
        self.page = self.page.next(backwards);
        self.table_state.select(Some(0));
    }

    fn visible_candidates(&self) -> Vec<Candidate> {
        let mut visible: Vec<Candidate> = self
            .candidates
            .iter()
            .filter(|candidate| candidate.module != "homebrew.official")
            .filter(|candidate| match self.page {
                Page::SystemJunk => matches!(
                    candidate.category,
                    crate::model::Category::Caches
                        | crate::model::Category::Logs
                        | crate::model::Category::Temporary
                ),
                Page::Developer => matches!(
                    candidate.category,
                    crate::model::Category::Developer | crate::model::Category::BrowserCaches
                ),
                Page::Applications => {
                    candidate.category == crate::model::Category::ApplicationLeftovers
                }
                Page::Overview | Page::DeepScan | Page::LargeFiles | Page::Duplicates => false,
                Page::Quarantine | Page::History | Page::Settings => false,
            })
            .filter(|candidate| {
                self.search.is_empty()
                    || candidate
                        .display_path()
                        .to_ascii_lowercase()
                        .contains(&self.search.to_ascii_lowercase())
                    || candidate
                        .module
                        .to_ascii_lowercase()
                        .contains(&self.search.to_ascii_lowercase())
            })
            .cloned()
            .collect();
        if self.sort_by_size {
            visible.sort_by_key(|left| std::cmp::Reverse(left.allocated_size));
        } else {
            visible.sort_by(|left, right| left.path.cmp(&right.path));
        }
        visible
    }

    fn visible_len(&self) -> usize {
        match self.page {
            Page::Quarantine => self.quarantine.len(),
            Page::History => self.history.len(),
            _ => self.visible_candidates().len(),
        }
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.visible_len();
        if len == 0 {
            self.table_state.select(Some(0));
            return;
        }
        let current = self.table_state.selected().unwrap_or(0) as isize;
        let next = (current + delta).clamp(0, (len - 1) as isize) as usize;
        self.table_state.select(Some(next));
    }

    fn toggle_selection(&mut self) {
        let candidates = self.visible_candidates();
        let Some(index) = self.table_state.selected() else {
            return;
        };
        let Some(candidate) = candidates.get(index) else {
            return;
        };
        if !candidate.risk_level.is_cleanable() || candidate.risk_level == RiskLevel::High {
            self.status = "HIGH/PROTECTED items cannot be selected for automated cleanup.".into();
            return;
        }
        if self.selected.contains(&candidate.id) {
            self.selected.remove(&candidate.id);
        } else {
            self.selected.insert(candidate.id.clone());
        }
    }

    fn select_all(&mut self) {
        for candidate in self.visible_candidates() {
            if candidate.risk_level.is_cleanable() && candidate.risk_level != RiskLevel::High {
                self.selected.insert(candidate.id);
            }
        }
    }

    fn ask_clean(&mut self, _context: &Context) {
        if self.job.is_some() {
            self.status = "Wait for the current job or press S to cancel a scan.".into();
            return;
        }
        let candidates: Vec<Candidate> = if self.selected.is_empty() {
            let visible = self.visible_candidates();
            let Some(index) = self.table_state.selected() else {
                return;
            };
            visible.get(index).cloned().into_iter().collect()
        } else {
            self.candidates
                .iter()
                .filter(|candidate| self.selected.contains(&candidate.id))
                .cloned()
                .collect()
        };
        let candidates: Vec<Candidate> = candidates
            .into_iter()
            .filter(|candidate| {
                candidate.risk_level.is_cleanable() && candidate.risk_level != RiskLevel::High
            })
            .collect();
        if candidates.is_empty() {
            self.status = "Select a candidate with Space first.".into();
            return;
        }
        let total: u64 = candidates
            .iter()
            .map(|candidate| candidate.allocated_size)
            .sum();
        self.modal = Some(Modal::ConfirmClean { candidates, total });
    }

    fn show_details(&mut self, context: &Context) {
        if self.page == Page::Quarantine {
            if let Some(record) = self
                .quarantine
                .get(self.table_state.selected().unwrap_or(0))
            {
                let lines = vec![
                    format!("id: {}", record.id),
                    format!("status: {}", record.status),
                    format!("original: {}", record.original_path),
                    format!("category: {}", record.category),
                    format!("module: {}", record.module),
                    format!("risk: {}", record.risk),
                    format!("rule: {}", record.rule_id),
                    format!("reason: {}", record.reason),
                    format!("logical: {}", format_bytes(record.logical_size)),
                    format!("allocated: {}", format_bytes(record.allocated_size)),
                    format!("created: {}", format_local_rfc3339(&record.created_at)),
                    format!(
                        "mode: 0o{:o}  uid {}  gid {}",
                        record.identity.mode & 0o7777,
                        record.identity.uid,
                        record.identity.gid
                    ),
                ];
                self.modal = Some(Modal::Details {
                    title: "Quarantine item".into(),
                    lines,
                });
            }
            return;
        }
        if self.page == Page::History {
            if let Some(operation) = self.history.get(self.table_state.selected().unwrap_or(0)) {
                self.modal = Some(Modal::Details {
                    title: format!("Operation #{}", operation.id),
                    lines: vec![
                        format!("kind: {}", operation.kind),
                        format!("target: {}", operation.target.clone().unwrap_or_default()),
                        format!("status: {}", operation.status),
                        format!("started: {}", format_local_rfc3339(&operation.started_at)),
                        format!(
                            "finished: {}",
                            operation
                                .finished_at
                                .as_deref()
                                .map(format_local_rfc3339)
                                .unwrap_or_else(|| "—".into())
                        ),
                        format!("items: {}", operation.items),
                        format!("quarantined: {}", format_bytes(operation.quarantined_bytes)),
                        format!("freed: {}", format_bytes(operation.freed_bytes)),
                        format!("skipped: {}", operation.skipped),
                        format!("failed: {}", operation.failed),
                        format!("error: {}", operation.error.clone().unwrap_or_default()),
                    ],
                });
            }
            return;
        }
        let visible = self.visible_candidates();
        let Some(candidate) = visible.get(self.table_state.selected().unwrap_or(0)) else {
            return;
        };
        let mut lines = vec![
            format!("path: {}", candidate.display_path()),
            format!("risk: {}", candidate.risk_level),
            format!("confidence: {}%", candidate.confidence),
            format!("module: {}", candidate.module),
            format!("category: {}", candidate.category),
            format!("rule: {}", candidate.rule_id),
            format!("logical: {}", format_bytes(candidate.logical_size)),
            format!("allocated: {}", format_bytes(candidate.allocated_size)),
            format!("last modified: {}", candidate.last_modified),
            format!("owner: {}", candidate.owner),
            format!("items: {}", candidate.item_count),
            format!("recommended: {}", candidate.recommended_action),
            format!("reason: {}", candidate.reason),
            "evidence:".into(),
        ];
        lines.extend(candidate.evidence.iter().map(|line| format!("  · {line}")));
        lines.push(format!(
            "inode: {}  dev: {}  mode: 0o{:o}",
            candidate.identity.ino,
            candidate.identity.dev,
            candidate.identity.mode & 0o7777
        ));
        let _ = context;
        self.modal = Some(Modal::Details {
            title: "Candidate detail".into(),
            lines,
        });
    }

    fn ask_restore(&mut self, _context: &Context) {
        if self.page != Page::Quarantine {
            self.status = "Restore is available on the Quarantine page.".into();
            return;
        }
        if self.job.is_some() {
            self.status = "Wait for the current job to finish.".into();
            return;
        }
        if let Some(record) = self
            .quarantine
            .get(self.table_state.selected().unwrap_or(0))
        {
            if record.status == crate::storage::history::QuarantineStatus::Quarantined {
                self.modal = Some(Modal::ConfirmRestore {
                    record: record.clone(),
                });
            } else {
                self.status = format!("Item status is {}; it cannot be restored.", record.status);
            }
        }
    }

    fn start_scan(&mut self, context: &Context) {
        if let Some(job) = &self.job {
            if job.progress.kind == JobKind::Scan {
                job.cancel.cancel();
                self.status = "Cancelling scan…".into();
            } else {
                self.status = "A cleanup is running; wait for it to finish.".into();
            }
            return;
        }
        let deep = self.deep_scan || self.page == Page::DeepScan;
        let paths = context.paths.clone();
        let config: Config = context.config.clone();
        let profile = context.profile;
        let (sender, receiver) = mpsc::channel();
        let progress = Arc::new(JobProgress::new(JobKind::Scan));
        let thread_progress = Arc::clone(&progress);
        let cancel = CancelToken::new_local();
        let thread_cancel = cancel.clone();
        std::thread::spawn(move || {
            let mut callback = |entry: &engine::scanner::WalkEntry| {
                thread_progress.entries.fetch_add(1, Ordering::Relaxed);
                if thread_progress
                    .entries
                    .load(Ordering::Relaxed)
                    .is_multiple_of(64)
                {
                    thread_progress.set_current(&entry.path.display().to_string());
                }
            };
            let mut request = ScanRequest {
                paths: &paths,
                config: &config,
                targets: vec![CleanTarget::All],
                deep,
                profile,
                cancel: thread_cancel,
                progress: &mut callback,
            };
            let result = engine::run(&mut request).map_err(|error| error.to_string());
            let _ = sender.send(BackgroundResult::Scan(result));
        });
        self.job = Some(Job {
            progress,
            cancel,
            receiver,
        });
        self.status = if deep {
            "Deep scan started…".into()
        } else {
            "Scan started…".into()
        };
    }

    fn start_clean(&mut self, context: &Context, candidates: Vec<Candidate>, total: u64) {
        if candidates.is_empty() {
            return;
        }
        let item_count = candidates.len();
        if self.job.is_some() {
            self.status = "Another job is already running.".into();
            return;
        }
        let paths = context.paths.clone();
        let config = context.config.clone();
        let allowed_roots = self.allowed_roots.clone();
        let policy = SafetyPolicy::new(context.paths.home.clone(), &context.config);
        let cancel = CancelToken::new_local();
        let thread_cancel = cancel.clone();
        let progress = Arc::new(JobProgress::new(JobKind::Clean));
        progress
            .total
            .store(candidates.len() as u64, Ordering::Relaxed);
        let thread_progress = Arc::clone(&progress);
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut callback = |update: &cleaner::CleanProgress| {
                thread_progress
                    .done
                    .store(update.index as u64, Ordering::Relaxed);
                thread_progress.set_current(&update.path);
            };
            let result = cleaner::execute(
                &paths,
                &config,
                &policy,
                &candidates,
                &allowed_roots,
                &CleanOptions {
                    dry_run: false,
                    permanent: false,
                    deep: true,
                    target_label: Some("tui".into()),
                },
                &thread_cancel,
                &mut callback,
            )
            .map_err(|error| error.to_string());
            let _ = sender.send(BackgroundResult::Clean(result));
        });
        self.job = Some(Job {
            progress,
            cancel,
            receiver,
        });
        self.status = format!(
            "Cleaning {item_count} item(s), {} allocated. Quarantine will not free space immediately.",
            format_bytes(total)
        );
        self.modal = None;
    }

    fn restore(&mut self, context: &Context, record: &QuarantineRecord) {
        let Some(history) = open_history(context) else {
            self.status = "History database is unavailable.".into();
            return;
        };
        let lock = match crate::storage::OperationLock::acquire(&context.paths.operation_lock_file)
        {
            Ok(lock) => lock,
            Err(error) => {
                self.status = format!("Restore failed: {error}");
                return;
            }
        };
        let policy = SafetyPolicy::new(context.paths.home.clone(), &context.config);
        let engine = QuarantineEngine::new(&context.paths, &history, &policy, &context.config);
        let operation = history.begin_operation("restore", Some("tui"), None).ok();
        let totals = crate::storage::history::OperationTotals {
            items: 1,
            ..crate::storage::history::OperationTotals::default()
        };
        match engine.restore(&record.id, None) {
            Ok(outcome) if outcome.restored => {
                if let Some(operation) = operation {
                    let _ = history.finish_operation(
                        operation,
                        crate::storage::OperationStatus::Completed,
                        &totals,
                        None,
                        None,
                    );
                }
                self.status = format!("Restored {}", outcome.destination);
                self.reload_quarantine(context);
                self.reload_history(context);
            }
            Ok(outcome) => {
                if let Some(operation) = operation {
                    let _ = history.finish_operation(
                        operation,
                        crate::storage::OperationStatus::Failed,
                        &crate::storage::history::OperationTotals::default(),
                        Some("restore destination conflict"),
                        None,
                    );
                }
                self.status = format!(
                    "Restore failed: {}",
                    outcome.error.unwrap_or_else(|| "destination exists".into())
                );
            }
            Err(error) => {
                if let Some(operation) = operation {
                    let _ = history.finish_operation(
                        operation,
                        crate::storage::OperationStatus::Failed,
                        &crate::storage::history::OperationTotals::default(),
                        Some(&error.to_string()),
                        None,
                    );
                }
                self.status = format!("Restore failed: {error}");
            }
        }
        drop(lock);
    }

    fn drain_background(&mut self, context: &Context) {
        let Some(job) = &self.job else {
            return;
        };
        let result = match job.receiver.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.status = "Background worker disconnected unexpectedly.".into();
                self.job = None;
                return;
            }
        };
        if let Some(result) = result {
            self.job = None;
            match result {
                BackgroundResult::Scan(Ok(output)) => {
                    let report = output.report;
                    let cancelled = report
                        .warnings
                        .iter()
                        .any(|warning| warning.contains("cancelled"));
                    if let Err(error) =
                        crate::commands::common::save_last_scan(&context.paths, &report)
                    {
                        self.status = format!("Scan finished, but snapshot save failed: {error}");
                    } else if cancelled {
                        self.status = "Scan cancelled; partial snapshot saved.".into();
                    } else {
                        self.status = format!(
                            "Scan complete: {} entries, {} candidates, {} SAFE, {} REVIEW.",
                            report.files_scanned,
                            report.candidates.len(),
                            report.summary.safe_items,
                            report.summary.review_items
                        );
                    }
                    self.candidates = report.candidates.clone();
                    self.allowed_roots = output.allowed_roots;
                    self.last_scan = Some(report);
                    self.selected.clear();
                    self.table_state.select(Some(0));
                }
                BackgroundResult::Scan(Err(error)) => {
                    self.status = format!("Scan failed: {error}");
                }
                BackgroundResult::Clean(Ok(outcome)) => {
                    self.status = format!(
                        "Clean complete: {} quarantined, {} failed, {} skipped; freed now {}.",
                        outcome.quarantined,
                        outcome.failed,
                        outcome.skipped,
                        format_bytes(outcome.freed_bytes)
                    );
                    let cleaned: HashSet<String> = outcome
                        .results
                        .iter()
                        .filter(|result| {
                            matches!(
                                result.status,
                                cleaner::CleanItemStatus::Quarantined
                                    | cleaner::CleanItemStatus::PermanentlyDeleted
                            )
                        })
                        .map(|result| result.candidate_id.clone())
                        .collect();
                    self.candidates
                        .retain(|candidate| !cleaned.contains(&candidate.id));
                    self.selected.clear();
                    self.reload_quarantine(context);
                    self.reload_history(context);
                }
                BackgroundResult::Clean(Err(error)) => {
                    self.status = format!("Clean failed: {error}");
                }
            }
        }
    }

    fn reload_quarantine(&mut self, context: &Context) {
        self.quarantine = load_quarantine(context);
    }

    fn reload_history(&mut self, context: &Context) {
        self.history = load_history(context);
    }

    fn draw(&mut self, frame: &mut Frame<'_>, context: &Context) {
        let area = frame.area();
        if area.width < 60 || area.height < 15 {
            frame.render_widget(
                Paragraph::new("Terminal too small. Resize to at least 60×15.")
                    .block(Block::default().borders(Borders::ALL).title(" Purge ")),
                area,
            );
            return;
        }
        let layout = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(5),
                Constraint::Length(2),
            ])
            .split(area);
        self.draw_header(frame, layout[0], context, area.width);
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(22), Constraint::Min(30)])
            .split(layout[1]);
        self.draw_sidebar(frame, body[0]);
        self.draw_page(frame, body[1], context);
        self.draw_footer(frame, layout[2], context);
        if let Some(modal) = &self.modal {
            self.draw_modal(frame, area, modal);
        }
    }

    fn draw_header(&self, frame: &mut Frame<'_>, area: Rect, context: &Context, width: u16) {
        let (free, total) = self
            .disk
            .as_ref()
            .map_or((0, 0), |disk| (disk.available_bytes, disk.total_bytes));
        let title = format!(
            " PURGE  /  {}   ·   profile {}   ·   free {} / {} ",
            self.page.title(),
            context.profile,
            format_bytes(free),
            format_bytes(total)
        );
        let style = Style::default().add_modifier(Modifier::BOLD);
        let mut lines = vec![Line::from(Span::styled(title, style))];
        if let Some(job) = &self.job {
            let elapsed = job.progress.started.elapsed();
            let current = job
                .progress
                .current
                .lock()
                .ok()
                .map_or_else(String::new, |c| c.clone());
            let text = match job.progress.kind {
                JobKind::Scan => format!(
                    "{} scanning · {} entries · {:.1}s · {}",
                    spinner(),
                    job.progress.entries.load(Ordering::Relaxed),
                    elapsed.as_secs_f64(),
                    crate::util::path::truncate_middle(&current, width.saturating_sub(65) as usize)
                ),
                JobKind::Clean => format!(
                    "{} cleaning · {}/{} · {:.1}s · {}",
                    spinner(),
                    job.progress.done.load(Ordering::Relaxed),
                    job.progress.total.load(Ordering::Relaxed),
                    elapsed.as_secs_f64(),
                    crate::util::path::truncate_middle(&current, width.saturating_sub(65) as usize)
                ),
            };
            lines.push(Line::from(Span::styled(
                format!(" {text}"),
                Style::default().fg(self.color(Color::Yellow)),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                format!(
                    " {}",
                    crate::util::path::truncate_middle(
                        &self.status,
                        width.saturating_sub(3) as usize
                    )
                ),
                Style::default().fg(self.color(Color::DarkGray)),
            )));
        }
        frame.render_widget(
            Paragraph::new(Text::from(lines)).block(Block::default().borders(Borders::ALL)),
            area,
        );
    }

    fn draw_sidebar(&self, frame: &mut Frame<'_>, area: Rect) {
        let items: Vec<ListItem<'_>> = PAGES
            .iter()
            .map(|(page, number, title)| {
                let selected = *page == self.page;
                let style = if selected {
                    Style::default()
                        .fg(self.color(Color::Green))
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(Line::from(Span::styled(
                    format!(" {number}  {title}"),
                    style,
                )))
            })
            .collect();
        frame.render_widget(
            List::new(items).block(Block::default().borders(Borders::ALL).title(" Purge ")),
            area,
        );
    }

    fn draw_footer(&self, frame: &mut Frame<'_>, area: Rect, _context: &Context) {
        let hints = if self.search_input {
            format!("/{}", self.search)
        } else {
            let base =
                " Tab pages  Space select  S scan  C clean  D details  R restore  / search  Q quit";
            if self.selected.is_empty() {
                base.to_string()
            } else {
                format!("{base}   ·   {} selected", self.selected.len())
            }
        };
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                hints,
                Style::default().fg(self.color(Color::DarkGray)),
            )))
            .block(Block::default().borders(Borders::TOP)),
            area,
        );
    }

    fn draw_page(&mut self, frame: &mut Frame<'_>, area: Rect, context: &Context) {
        match self.page {
            Page::Overview => self.draw_overview(frame, area, context),
            Page::DeepScan => self.draw_deep_scan(frame, area, context),
            Page::SystemJunk | Page::Developer | Page::Applications => {
                self.draw_candidates(frame, area, context)
            }
            Page::LargeFiles => self.draw_large_files(frame, area),
            Page::Duplicates => self.draw_duplicates(frame, area),
            Page::Quarantine => self.draw_quarantine(frame, area, context),
            Page::History => self.draw_history(frame, area, context),
            Page::Settings => self.draw_settings(frame, area, context),
        }
    }

    fn draw_overview(&self, frame: &mut Frame<'_>, area: Rect, context: &Context) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(9),
                Constraint::Min(4),
            ])
            .split(area);
        let ratio = self.disk.as_ref().map_or(0.0, |disk| {
            if disk.total_bytes == 0 {
                0.0
            } else {
                disk.used_bytes as f64 / disk.total_bytes as f64
            }
        });
        frame.render_widget(
            Gauge::default()
                .block(Block::default().borders(Borders::ALL).title(" APFS usage "))
                .gauge_style(
                    Style::default()
                        .fg(self.color(if ratio > 0.9 {
                            Color::Red
                        } else {
                            Color::Green
                        }))
                        .bg(self.color(Color::DarkGray)),
                )
                .ratio(ratio.clamp(0.0, 1.0))
                .label(format!("{:.1}% used", ratio * 100.0)),
            chunks[0],
        );
        let mut lines = Vec::new();
        if let Some(scan) = &self.last_scan {
            lines.push(Line::from(format!(
                " Last scan      {} ({})",
                format_local_rfc3339(&scan.generated_at),
                format_duration(Duration::from_millis(scan.duration_ms))
            )));
            lines.push(Line::from(format!(
                " Entries        {} files · {} directories · {} errors",
                scan.files_scanned,
                scan.directories_scanned,
                scan.errors.len()
            )));
            lines.push(Line::from(format!(
                " Candidates     {} SAFE ({}) · {} REVIEW ({}) · {} HIGH ({})",
                scan.summary.safe_items,
                format_bytes(scan.summary.safe_allocated_bytes),
                scan.summary.review_items,
                format_bytes(scan.summary.review_allocated_bytes),
                scan.summary.high_items,
                format_bytes(scan.summary.high_allocated_bytes)
            )));
        } else {
            lines.push(Line::from(
                " No scan yet. Press S to analyze authorized cleanup locations.",
            ));
        }
        lines.push(Line::from(format!(
            " Quarantine     {} item(s) · {} allocated",
            self.quarantine
                .iter()
                .filter(|record| record.status
                    == crate::storage::history::QuarantineStatus::Quarantined)
                .count(),
            format_bytes(
                self.quarantine
                    .iter()
                    .filter(|record| record.status
                        == crate::storage::history::QuarantineStatus::Quarantined)
                    .map(|record| record.allocated_size)
                    .sum()
            )
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            " Safety: quarantine by default · protected paths · no telemetry · local only",
            Style::default().fg(self.color(Color::DarkGray)),
        )));
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(Block::default().borders(Borders::ALL).title(" Summary "))
                .wrap(Wrap { trim: false }),
            chunks[1],
        );
        let tips = vec![
            Line::from(" Keyboard"),
            Line::from("   S       scan (deep on page 02/with X)"),
            Line::from("   Space   select · A all · N none"),
            Line::from("   C       clean selected/current"),
            Line::from("   D       details · R restore"),
            Line::from("   Tab     navigate · / search · Q quit"),
            Line::from(""),
            Line::from(Span::styled(
                " File cleaning is quarantined; empty quarantine explicitly to reclaim space.",
                Style::default().fg(self.color(Color::DarkGray)),
            )),
        ];
        frame.render_widget(
            Paragraph::new(Text::from(tips))
                .block(Block::default().borders(Borders::ALL).title(" Actions ")),
            chunks[2],
        );
        let _ = context;
    }

    fn draw_deep_scan(&self, frame: &mut Frame<'_>, area: Rect, context: &Context) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(10)])
            .split(area);
        let mut lines = Vec::new();
        if let Some(job) = &self.job
            && job.progress.kind == JobKind::Scan
        {
            lines.push(Line::from(format!(
                "{} Scanning · {} entries",
                spinner(),
                job.progress.entries.load(Ordering::Relaxed)
            )));
            lines.push(Line::from(""));
        }
        lines.push(Line::from(format!(
            " Deep project scan: {}   (X toggles)",
            if self.deep_scan { "on" } else { "off" }
        )));
        if let Some(scan) = &self.last_scan {
            lines.push(Line::from(format!(
                " Last scan: {} · profile {} · {} entries · {} roots",
                format_local_rfc3339(&scan.generated_at),
                scan.profile,
                scan.files_scanned,
                scan.roots.len()
            )));
            lines.push(Line::from(format!(
                " Logical {} · allocated {} · hardlink duplicates {} · sparse {}",
                format_bytes(scan.logical_bytes),
                format_bytes(scan.allocated_bytes),
                scan.hardlink_duplicates,
                scan.sparse_files
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(" Analysis roots"));
            for root in scan.roots.iter().take(10) {
                lines.push(Line::from(format!("   {root}")));
            }
            if scan.roots.len() > 10 {
                lines.push(Line::from(format!("   … {} more", scan.roots.len() - 10)));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(" Errors"));
            if scan.errors.is_empty() {
                lines.push(Line::from("   none"));
            } else {
                for error in scan.errors.iter().take(5) {
                    lines.push(Line::from(format!(
                        "   {} — {}",
                        error.path,
                        crate::util::path::truncate_middle(&error.message, 60)
                    )));
                }
            }
        } else {
            lines.push(Line::from(
                " No scan yet. Press S to run a targeted scan; X enables deep project artifacts.",
            ));
        }
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(Block::default().borders(Borders::ALL).title(" Deep scan "))
                .wrap(Wrap { trim: false }),
            chunks[0],
        );
        let rows: Vec<Row<'_>> = self
            .modules
            .iter()
            .map(|module| {
                Row::new(vec![
                    Cell::from(if module.available { "yes" } else { "no" }),
                    Cell::from(module.name.clone()),
                    Cell::from(module.detail.clone()),
                ])
            })
            .collect();
        let table = Table::new(
            rows,
            [
                Constraint::Length(4),
                Constraint::Length(12),
                Constraint::Min(20),
            ],
        )
        .header(
            Row::new(vec!["AVAIL", "MODULE", "DETAIL"])
                .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(Block::default().borders(Borders::ALL).title(" Modules "));
        frame.render_widget(table, chunks[1]);
        let _ = context;
    }

    fn draw_candidates(&mut self, frame: &mut Frame<'_>, area: Rect, _context: &Context) {
        let visible = self.visible_candidates();
        if visible.is_empty() {
            let message = if self.last_scan.is_some() {
                "No candidates on this page. Scan or switch pages."
            } else {
                "No scan data. Press S to scan."
            };
            frame.render_widget(
                Paragraph::new(message).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(format!(" {} ", self.page.title())),
                ),
                area,
            );
            return;
        }
        let rows: Vec<Row<'_>> = visible
            .iter()
            .map(|candidate| {
                let selected = self.selected.contains(&candidate.id);
                let risk_style = Style::default().fg(self.risk_color(candidate.risk_level));
                Row::new(vec![
                    Cell::from(if selected { "[x]" } else { "[ ]" }),
                    Cell::from(candidate.risk_level.label()),
                    Cell::from(format_bytes(candidate.allocated_size)),
                    Cell::from(format!("{}%", candidate.confidence)),
                    Cell::from(candidate.module.clone()),
                    Cell::from(candidate.display_path()),
                ])
                .style(risk_style)
            })
            .collect();
        let table = Table::new(
            rows,
            [
                Constraint::Length(3),
                Constraint::Length(9),
                Constraint::Length(9),
                Constraint::Length(5),
                Constraint::Length(18),
                Constraint::Min(20),
            ],
        )
        .header(
            Row::new(vec!["", "RISK", "SIZE", "CONF", "MODULE", "PATH"])
                .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(Block::default().borders(Borders::ALL).title(format!(
            " {} · {} shown ",
            self.page.title(),
            visible.len()
        )))
        .row_highlight_style(
            Style::default()
                .bg(self.color(Color::DarkGray))
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("› ");
        frame.render_stateful_widget(table, area, &mut self.table_state);
    }

    fn draw_large_files(&self, frame: &mut Frame<'_>, area: Rect) {
        let lines = vec![
            Line::from(" Large file analysis is read-only and independent of cleanup plans."),
            Line::from(""),
            Line::from("   purge find large --min-size 1GB"),
            Line::from("   purge find large --min-size 500MB --path ~/Developer --json"),
            Line::from(""),
            Line::from(" The dashboard intentionally does not treat large files as junk."),
            Line::from(" Use `purge analyze --path <dir>` for directory breakdowns."),
        ];
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Large files "),
                )
                .wrap(Wrap { trim: false }),
            area,
        );
    }

    fn draw_duplicates(&self, frame: &mut Frame<'_>, area: Rect) {
        let lines = vec![
            Line::from(
                " Duplicate detection uses size grouping, partial BLAKE3, then full BLAKE3.",
            ),
            Line::from(""),
            Line::from("   purge find duplicates --path ~/Developer"),
            Line::from("   purge find duplicates --min-size 10MB --json"),
            Line::from(""),
            Line::from(
                " Purge never deletes duplicates automatically. Hard links are treated as one inode.",
            ),
            Line::from(
                " Photos libraries, app bundles, Git internals and cloud data are excluded.",
            ),
        ];
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(Block::default().borders(Borders::ALL).title(" Duplicates "))
                .wrap(Wrap { trim: false }),
            area,
        );
    }

    fn draw_quarantine(&mut self, frame: &mut Frame<'_>, area: Rect, _context: &Context) {
        let rows: Vec<Row<'_>> = self
            .quarantine
            .iter()
            .map(|record| {
                Row::new(vec![
                    Cell::from(record.id.chars().take(8).collect::<String>()),
                    Cell::from(record.status.to_string()),
                    Cell::from(format_bytes(record.allocated_size)),
                    Cell::from(format_local_rfc3339(&record.created_at)),
                    Cell::from(record.original_path.clone()),
                ])
            })
            .collect();
        let visible = rows.is_empty();
        let table = Table::new(
            rows,
            [
                Constraint::Length(9),
                Constraint::Length(11),
                Constraint::Length(9),
                Constraint::Length(16),
                Constraint::Min(20),
            ],
        )
        .header(
            Row::new(vec!["ID", "STATUS", "SIZE", "CREATED", "ORIGINAL PATH"])
                .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(Block::default().borders(Borders::ALL).title(" Quarantine "))
        .row_highlight_style(
            Style::default()
                .bg(self.color(Color::DarkGray))
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("› ");
        frame.render_stateful_widget(table, area, &mut self.table_state);
        if visible {
            frame.render_widget(
                Paragraph::new(
                    "Quarantine is empty. Quarantined files do not free space until emptied.",
                )
                .block(Block::default().borders(Borders::ALL)),
                area,
            );
        }
    }

    fn draw_history(&mut self, frame: &mut Frame<'_>, area: Rect, _context: &Context) {
        let rows: Vec<Row<'_>> = self
            .history
            .iter()
            .map(|operation| {
                Row::new(vec![
                    Cell::from(operation.id.to_string()),
                    Cell::from(operation.kind.clone()),
                    Cell::from(operation.status.to_string()),
                    Cell::from(operation.items.to_string()),
                    Cell::from(format_bytes(operation.freed_bytes)),
                    Cell::from(format_local_rfc3339(&operation.started_at)),
                ])
            })
            .collect();
        let table = Table::new(
            rows,
            [
                Constraint::Length(5),
                Constraint::Length(18),
                Constraint::Length(11),
                Constraint::Length(6),
                Constraint::Length(9),
                Constraint::Min(18),
            ],
        )
        .header(
            Row::new(vec!["ID", "KIND", "STATUS", "ITEMS", "FREED", "STARTED"])
                .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(Block::default().borders(Borders::ALL).title(" History "))
        .row_highlight_style(
            Style::default()
                .bg(self.color(Color::DarkGray))
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("› ");
        frame.render_stateful_widget(table, area, &mut self.table_state);
    }

    fn draw_settings(&self, frame: &mut Frame<'_>, area: Rect, context: &Context) {
        let mut lines = vec![
            Line::from(format!(
                " Config file:    {}",
                context.paths.config_file.display()
            )),
            Line::from(format!(
                " Data directory: {}",
                context.paths.data_dir.display()
            )),
            Line::from(format!(
                " Quarantine:     {}",
                context.paths.quarantine_dir.display()
            )),
            Line::from(format!(" Profile:        {}", context.profile)),
            Line::from(format!(
                " Confirmation:   {}",
                context.config.cleanup.require_confirmation
            )),
            Line::from(format!(
                " Min age:        {} day(s)",
                context.config.cleanup.minimum_age_days
            )),
            Line::from(format!(
                " Quarantine cap: {} · retention {} day(s) · auto-delete {}",
                format_bytes(context.config.quarantine.max_size_bytes),
                context.config.quarantine.retention_days,
                context.config.quarantine.automatic_permanent_deletion
            )),
            Line::from(format!(
                " Telemetry:      {} (disabled by design)",
                context.config.general.telemetry
            )),
            Line::from(""),
            Line::from(" Safety invariants"),
            Line::from("   · Telemetry cannot be enabled."),
            Line::from("   · Unknown paths are never auto-cleaned."),
            Line::from("   · Cloud and File Provider data are protected."),
            Line::from("   · Symlinks are never followed."),
            Line::from("   · Permanent deletion is always explicit."),
        ];
        if !context.config_warnings.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(" Configuration warnings"));
            for warning in &context.config_warnings {
                lines.push(Line::from(format!("   · {warning}")));
            }
        }
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(Block::default().borders(Borders::ALL).title(" Settings "))
                .wrap(Wrap { trim: false }),
            area,
        );
    }

    fn draw_modal(&self, frame: &mut Frame<'_>, area: Rect, modal: &Modal) {
        let (title, lines, height) = match modal {
            Modal::Details { title, lines } => (title.clone(), lines.clone(), 20),
            Modal::ConfirmClean { candidates, total } => (
                " Confirm cleanup".into(),
                vec![
                    format!("{} candidate(s) selected.", candidates.len()),
                    format!("{} allocated.", format_bytes(*total)),
                    "Items will be moved to quarantine unless they fail revalidation.".into(),
                    "Quarantine does not free disk space until emptied.".into(),
                    String::new(),
                    "Press Y/Enter to continue, N/Esc to cancel.".into(),
                ],
                10,
            ),
            Modal::ConfirmRestore { record } => (
                " Confirm restore".into(),
                vec![
                    format!("Restore {}?", record.original_path),
                    "Existing destination files are never overwritten.".into(),
                    String::new(),
                    "Press Y/Enter to restore, N/Esc to cancel.".into(),
                ],
                8,
            ),
        };
        let width = area.width.saturating_sub(10).min(100);
        let height = height.min(area.height.saturating_sub(4));
        let rect = Rect {
            x: area.x + (area.width.saturating_sub(width)) / 2,
            y: area.y + (area.height.saturating_sub(height)) / 2,
            width,
            height,
        };
        frame.render_widget(Clear, rect);
        frame.render_widget(
            Paragraph::new(Text::from(
                lines.into_iter().map(Line::from).collect::<Vec<_>>(),
            ))
            .block(Block::default().borders(Borders::ALL).title(title))
            .wrap(Wrap { trim: false }),
            rect,
        );
    }

    fn risk_color(&self, risk: RiskLevel) -> Color {
        if self.no_color {
            return Color::Reset;
        }
        match risk {
            RiskLevel::Safe => Color::Green,
            RiskLevel::Review => Color::Yellow,
            RiskLevel::High | RiskLevel::Protected => Color::Red,
        }
    }

    fn color(&self, color: Color) -> Color {
        if self.no_color { Color::Reset } else { color }
    }
}

fn draw_selector(
    frame: &mut Frame<'_>,
    context: &Context,
    candidates: &[Candidate],
    selected: &HashSet<String>,
    table_state: &mut TableState,
) {
    let area = frame.area();
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(2),
        ])
        .split(area);
    frame.render_widget(
        Paragraph::new(Line::from(format!(
            " PURGE  /  INTERACTIVE CLEAN   ·   {} selected / {} items",
            selected.len(),
            candidates.len()
        )))
        .block(Block::default().borders(Borders::ALL)),
        layout[0],
    );
    let rows: Vec<Row<'_>> = candidates
        .iter()
        .map(|candidate| {
            let risk_color = if context.output.color {
                match candidate.risk_level {
                    RiskLevel::Safe => Color::Green,
                    RiskLevel::Review => Color::Yellow,
                    RiskLevel::High | RiskLevel::Protected => Color::Red,
                }
            } else {
                Color::Reset
            };
            let style = Style::default().fg(risk_color);
            Row::new(vec![
                Cell::from(if selected.contains(&candidate.id) {
                    "[x]"
                } else {
                    "[ ]"
                }),
                Cell::from(candidate.risk_level.label()),
                Cell::from(format_bytes(candidate.allocated_size)),
                Cell::from(format!("{}%", candidate.confidence)),
                Cell::from(candidate.module.clone()),
                Cell::from(candidate.display_path()),
            ])
            .style(style)
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(3),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(5),
            Constraint::Length(18),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(vec!["", "RISK", "SIZE", "CONF", "MODULE", "PATH"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Select items "),
    )
    .row_highlight_style(
        Style::default()
            .bg(if context.output.color {
                Color::DarkGray
            } else {
                Color::Reset
            })
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("› ");
    frame.render_stateful_widget(table, layout[1], table_state);
    frame.render_widget(
        Paragraph::new(" Space toggle · A all · N none · Enter confirm selection · Esc cancel")
            .style(Style::default().fg(Color::DarkGray))
            .block(Block::default().borders(Borders::TOP)),
        layout[2],
    );
}

struct TerminalGuard {
    active: bool,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode().map_err(|error| PurgeError::Message(error.to_string()))?;
        execute!(io::stdout(), EnterAlternateScreen, crossterm::cursor::Hide).map_err(|error| {
            let _ = disable_raw_mode();
            PurgeError::Message(error.to_string())
        })?;
        Ok(Self { active: true })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = disable_raw_mode();
            let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
        }
    }
}

fn new_terminal() -> Result<Terminal<CrosstermBackend<io::Stdout>>> {
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal =
        Terminal::new(backend).map_err(|error| PurgeError::Message(error.to_string()))?;
    terminal
        .clear()
        .map_err(|error| PurgeError::Message(error.to_string()))?;
    Ok(terminal)
}

fn load_quarantine(context: &Context) -> Vec<QuarantineRecord> {
    if !context.paths.db_file.exists() {
        return Vec::new();
    }
    History::open(&context.paths.db_file)
        .and_then(|history| history.list_quarantine(None))
        .unwrap_or_default()
}

fn load_history(context: &Context) -> Vec<crate::storage::OperationRecord> {
    if !context.paths.db_file.exists() {
        return Vec::new();
    }
    History::open(&context.paths.db_file)
        .and_then(|history| history.list_operations(100))
        .unwrap_or_default()
}

fn open_history(context: &Context) -> Option<History> {
    if !context.paths.db_file.exists() {
        return None;
    }
    History::open(&context.paths.db_file).ok()
}

fn spinner() -> &'static str {
    const FRAMES: [&str; 4] = ["⠋", "⠙", "⠹", "⠸"];
    let index = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_millis() as usize
        / 120
        % FRAMES.len();
    FRAMES[index]
}
