//! Local Flight Bundle v1 inspection. Readers never create locks or files.
use crate::{BundleFiles, EventRecord, FlightError, Manifest, RingPolicy, Severity, bundle, scrub};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs::{self, File, TryLockError},
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, FlightError>;

fn check_file(path: &Path) -> io::Result<()> {
    if path.symlink_metadata()?.is_file() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "flight entry must be a regular file",
        ))
    }
}

fn read_manifest(dir: &Path) -> Result<Manifest> {
    check_file(&dir.join("manifest.json"))?;
    Manifest::read(dir)
}

/// Missing roots and directories still being initialized contain no published flights.
pub fn flights(root: &Path) -> Result<Vec<Manifest>> {
    let entries = match root.read_dir() {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };
    let mut found = vec![];
    for entry in entries {
        let entry = entry?;
        let id = entry.file_name();
        if entry.file_type()?.is_dir()
            && bundle::valid_id(&id.to_string_lossy())
            && let Ok(manifest) = read_manifest(&entry.path())
            && manifest.flight_id == id.to_string_lossy()
        {
            found.push(manifest);
        }
    }
    found.sort_by(|a, b| {
        b.started_at_ms
            .cmp(&a.started_at_ms)
            .then(b.flight_id.cmp(&a.flight_id))
    });
    Ok(found)
}

pub fn select(root: &Path, id: Option<&str>) -> Result<(PathBuf, Manifest)> {
    let manifest = if let Some(id) = id {
        if !bundle::valid_id(id) || !root.join(id).symlink_metadata()?.is_dir() {
            return Err(FlightError::Invalid("invalid flight directory"));
        }
        let manifest = read_manifest(&root.join(id))?;
        if manifest.flight_id != id {
            return Err(FlightError::Invalid("flight ID mismatch"));
        }
        manifest
    } else {
        flights(root)?
            .into_iter()
            .next()
            .ok_or(FlightError::Invalid("no flights in store"))?
    };
    Ok((root.join(&manifest.flight_id), manifest))
}

enum Lock {
    Active,
    Missing,
    Available(File),
}

fn lock(dir: &(impl BundleFiles + ?Sized), exclusive: bool) -> Result<Lock> {
    let lock = match dir.open_file(Path::new(".active.lock")) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Lock::Missing),
        Err(e) => return Err(e.into()),
    };
    let attempt = if exclusive {
        lock.try_lock()
    } else {
        lock.try_lock_shared()
    };
    match attempt {
        Ok(()) => Ok(Lock::Available(lock)),
        Err(TryLockError::WouldBlock) => Ok(Lock::Active),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

fn index_row(m: &Manifest, active: bool) -> Value {
    json!({"flight_id":m.flight_id,"started_at_ms":m.started_at_ms,"ended_at_ms":m.ended_at_ms,
        "command":m.command,"mode":m.mode,"pinned":m.pinned,"pin_reasons":m.pin_reasons,
        "event_count":m.event_count,"first_error_seq":m.first_error_seq,"marks":m.marks,"active":active})
}

/// Return the total number of manifests and the newest requested rows.
pub fn list(root: &Path, limit: usize) -> Result<(usize, Vec<Value>)> {
    let manifests = flights(root)?;
    let total = manifests.len();
    let mut rows = Vec::with_capacity(limit.min(total));
    for m in manifests.into_iter().take(limit) {
        let active = matches!(lock(&root.join(&m.flight_id), false)?, Lock::Active);
        rows.push(index_row(&m, active));
    }
    Ok((total, rows))
}

fn bytes_stored(path: &Path, children: bool) -> io::Result<u64> {
    let mut bytes = 0u64;
    for entry in path.read_dir()? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_file() {
            bytes = bytes.saturating_add(entry.metadata()?.len());
        } else if children && ty.is_dir() {
            bytes = bytes.saturating_add(bytes_stored(&entry.path(), false)?);
        }
    }
    Ok(bytes)
}

pub fn status(root: &Path, policy: RingPolicy) -> Result<Value> {
    let mut counts = [0u64; 2];
    let mut bytes = [0u64; 2];
    let mut active = 0;
    for m in flights(root)? {
        let dir = root.join(m.flight_id);
        let bucket = usize::from(m.pinned);
        counts[bucket] += 1;
        bytes[bucket] = bytes[bucket].saturating_add(bytes_stored(&dir, true)?);
        active += u64::from(matches!(lock(&dir, false)?, Lock::Active));
    }
    Ok(
        json!({"root":root,"total_flights":counts.iter().sum::<u64>(),"active_count":active,
        "unpinned_count":counts[0],"unpinned_bytes":bytes[0],"pinned_count":counts[1],"pinned_bytes":bytes[1],
        "max_unpinned_bytes":policy.max_bytes,"max_age_days":policy.max_age_days,"max_pinned_bytes":policy.max_pinned_bytes}),
    )
}

pub fn purge(
    root: &Path,
    cutoff_ms: Option<u64>,
    include_pinned: bool,
    dry_run: bool,
) -> Result<Value> {
    let mut selected = vec![];
    for candidate in flights(root)? {
        let dir = root.join(&candidate.flight_id);
        let Lock::Available(_guard) = lock(&dir, true)? else {
            continue;
        };
        // Re-read the retention decision under the same lock held through deletion.
        let m = read_manifest(&dir)?;
        if m.flight_id != candidate.flight_id
            || (m.pinned && !include_pinned)
            || cutoff_ms.is_some_and(|cutoff| m.ended_at_ms.unwrap_or(m.started_at_ms) >= cutoff)
        {
            continue;
        }
        if !dry_run {
            fs::remove_dir_all(&dir)?;
        }
        selected.push(m.flight_id);
    }
    Ok(json!({"dry_run":dry_run,"flights":selected}))
}

/// A missing newline is an uncommitted record, even when its prefix parses as JSON.
fn scan<T: DeserializeOwned>(file: File, mut consume: impl FnMut(T)) -> Result<bool> {
    let mut reader = BufReader::new(file);
    let mut buf = vec![];
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            return Ok(false);
        }
        if !buf.ends_with(b"\n") {
            return Ok(true);
        }
        match serde_json::from_slice(&buf) {
            Ok(row) => consume(row),
            Err(_) if reader.fill_buf()?.is_empty() => return Ok(true),
            Err(e) => return Err(e.into()),
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(try_from = "Value")]
struct CastRow(Value);

impl TryFrom<Value> for CastRow {
    type Error = &'static str;
    fn try_from(value: Value) -> std::result::Result<Self, Self::Error> {
        let header = value["version"] == 3
            && value["term"]["cols"].is_u64()
            && value["term"]["rows"].is_u64();
        let record = value.as_array().is_some_and(|row| {
            row.len() == 3
                && row[0].as_f64().is_some_and(|delta| delta >= 0.0)
                && row[1].is_string()
                && row[2].is_string()
        });
        if header || record {
            Ok(Self(value))
        } else {
            Err("invalid terminal.cast record")
        }
    }
}

fn scan_cast(source: &(impl BundleFiles + ?Sized), mut consume: impl FnMut(Value)) -> Result<bool> {
    match source.open_file(Path::new("terminal.cast")) {
        Ok(file) => scan(file, |CastRow(row)| consume(row)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub fn cast_rows(source: &Path) -> Result<(Vec<Value>, bool)> {
    let mut rows = vec![];
    let truncated = scan_cast(source, |row| rows.push(row))?;
    Ok((rows, truncated))
}

pub struct Recording {
    pub dir: PathBuf,
    pub manifest: Manifest,
    pub events: Vec<EventRecord>,
    pub truncated_tail: bool,
}

#[derive(Clone, Copy, Default)]
pub enum Anchor {
    #[default]
    Last,
    Error,
    Mark(Option<u64>),
}

#[derive(Default)]
pub struct Window<'a> {
    pub from_seq: Option<u64>,
    pub to_seq: Option<u64>,
    pub from_ms: Option<u64>,
    pub to_ms: Option<u64>,
    pub turn: Option<&'a str>,
}

fn is_mark(e: &EventRecord) -> bool {
    matches!(e.event_name.as_str(), "mark" | "user.mark")
}
fn is_error(e: &EventRecord) -> bool {
    matches!(e.severity, Severity::Error | Severity::Fatal)
        || !e.errors.is_empty()
        || e.attrs.get("error_kind").is_some()
}

pub fn summary(dir: &(impl BundleFiles + ?Sized), m: &Manifest) -> Result<Value> {
    let mut first = Value::Null;
    let mut mark = Value::Null;
    let mut count = 0u64;
    let truncated = scan(
        dir.open_file(Path::new("events.jsonl"))?,
        |e: EventRecord| {
            count += 1;
            let highlight = || {
                let mut row = brief(&e);
                if let Some(text) = ["message", "note", "error_kind"]
                    .into_iter()
                    .find_map(|k| e.attrs.get(k)?.as_str())
                {
                    row["highlight"] = json!(text.chars().take(96).collect::<String>());
                }
                row
            };
            if Some(e.seq) == m.first_error_seq || (first.is_null() && is_error(&e)) {
                first = highlight();
            }
            if is_mark(&e) || m.marks.contains(&e.seq) {
                mark = highlight();
            }
        },
    )?;
    let cast_truncated = scan_cast(dir, |_| {})?;
    let mut value = index_row(m, matches!(lock(dir, false)?, Lock::Active));
    value["event_count"] = json!(count);
    value["first_error_seq"] = first["seq"].clone();
    value["first_error"] = first;
    value["latest_mark"] = mark;
    value["truncated_tail"] = json!(truncated || cast_truncated);
    Ok(value)
}

impl Recording {
    pub fn open(dir: PathBuf, manifest: Manifest) -> Result<Self> {
        let (events, truncated_tail) = read_events(&dir)?;
        Ok(Self {
            dir,
            manifest,
            events,
            truncated_tail,
        })
    }

    /// Read through an integration's confined file handles. Use the same source for report details.
    pub fn from_files(dir: PathBuf, manifest: Manifest, files: &impl BundleFiles) -> Result<Self> {
        let (events, truncated_tail) = read_events(files)?;
        Ok(Self {
            dir,
            manifest,
            events,
            truncated_tail,
        })
    }

    pub fn anchor(&self, which: Anchor) -> Result<usize> {
        let pos = match which {
            Anchor::Last => self.events.len().checked_sub(1),
            Anchor::Error => self
                .events
                .iter()
                .position(|e| Some(e.seq) == self.manifest.first_error_seq)
                .or_else(|| self.events.iter().position(is_error)),
            Anchor::Mark(number) => {
                let marks: Vec<_> = self
                    .events
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| is_mark(e) || self.manifest.marks.contains(&e.seq))
                    .collect();
                match number {
                    None => marks.last(),
                    Some(n) => marks
                        .iter()
                        .find(|(_, e)| e.seq == n)
                        .or_else(|| marks.get(usize::try_from(n.checked_sub(1)?).ok()?)),
                }
                .map(|(i, _)| *i)
            }
        };
        pos.ok_or(FlightError::Invalid("selected event or bookmark not found"))
    }

    /// Breadth-first traversal gives nearer relatives priority under small output budgets.
    pub fn causal(&self, anchor: usize) -> Vec<usize> {
        let mut seq = HashMap::new();
        let mut children: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut spans: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut requests: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, e) in self.events.iter().enumerate() {
            seq.insert(e.seq, i);
            if let Some(cause) = e.cause_seq {
                children.entry(cause).or_default().push(i);
            }
            if let Some(span) = e.span_id {
                spans.entry(span).or_default().push(i);
            }
            if let Some(request) = e.request_id.as_deref() {
                requests.entry(request).or_default().push(i);
            }
        }
        let mut visited = HashSet::from([anchor]);
        let mut queue = VecDeque::from([anchor]);
        let mut ordered = vec![];
        while let Some(i) = queue.pop_front() {
            let e = &self.events[i];
            ordered.push(i);
            let mut add = |next| {
                if visited.insert(next) {
                    queue.push_back(next);
                }
            };
            if let Some(parent) = e.cause_seq.and_then(|s| seq.get(&s)) {
                add(*parent);
            }
            for child in children.remove(&e.seq).into_iter().flatten() {
                add(child);
            }
            for peer in e
                .span_id
                .and_then(|s| spans.remove(&s))
                .into_iter()
                .flatten()
            {
                add(peer);
            }
            for peer in e
                .request_id
                .as_deref()
                .and_then(|s| requests.remove(s))
                .into_iter()
                .flatten()
            {
                add(peer);
            }
        }
        ordered
    }

    pub fn slice(&self, w: &Window<'_>) -> Result<Vec<usize>> {
        if matches!((w.from_seq,w.to_seq),(Some(a),Some(b)) if a>b)
            || matches!((w.from_ms,w.to_ms),(Some(a),Some(b)) if a>b)
        {
            return Err(FlightError::Invalid("window start exceeds its end"));
        }
        let mut turns = HashSet::new();
        Ok(self
            .events
            .iter()
            .enumerate()
            .filter_map(|(i, e)| {
                let id = e.attrs.get("turn_id").and_then(Value::as_str);
                if e.event_name == "turn.started"
                    && let Some(id) = id
                {
                    turns.insert(id);
                }
                let in_turn = w
                    .turn
                    .is_none_or(|turn| id.map_or_else(|| turns.contains(turn), |id| id == turn));
                if e.event_name == "turn.settled"
                    && let Some(id) = id
                {
                    turns.remove(id);
                }
                (in_turn
                    && w.from_seq.is_none_or(|n| e.seq >= n)
                    && w.to_seq.is_none_or(|n| e.seq <= n)
                    && w.from_ms.is_none_or(|n| e.ts_ms >= n)
                    && w.to_ms.is_none_or(|n| e.ts_ms <= n))
                .then_some(i)
            })
            .collect())
    }

    pub fn focused_window(&self, window: &Window<'_>, which: Option<Anchor>) -> Result<Vec<usize>> {
        let indices = self.slice(window)?;
        let Some(which) = which else {
            return Ok(indices);
        };
        let anchor = self.anchor(which)?;
        let allowed: HashSet<_> = indices.into_iter().collect();
        if !allowed.contains(&anchor) {
            return Err(FlightError::Invalid(
                "selected anchor is outside the requested window",
            ));
        }
        Ok(self
            .causal(anchor)
            .into_iter()
            .filter(|i| allowed.contains(i))
            .collect())
    }
}

/// Retain an unterminated row between reads. Appending the newline commits it.
struct TailFile {
    reader: BufReader<File>,
    pending: Vec<u8>,
}

impl TailFile {
    fn open(path: &Path) -> io::Result<Self> {
        check_file(path)?;
        Ok(Self {
            reader: BufReader::new(File::open(path)?),
            pending: vec![],
        })
    }

    fn next<T: DeserializeOwned>(&mut self) -> Result<Option<T>> {
        if !self.pending.ends_with(b"\n") {
            self.reader.read_until(b'\n', &mut self.pending)?;
        }
        if !self.pending.ends_with(b"\n") {
            return Ok(None);
        }
        match serde_json::from_slice(&self.pending) {
            Ok(row) => {
                self.pending.clear();
                Ok(Some(row))
            }
            Err(_) if self.reader.fill_buf()?.is_empty() => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

pub struct TailOptions {
    pub cast: bool,
    pub once: bool,
    pub limit: Option<usize>,
    pub follow: Option<Duration>,
}

pub fn tail(
    dir: &Path,
    options: TailOptions,
    mut emit: impl FnMut(Value) -> Result<()>,
) -> Result<()> {
    let mut events = TailFile::open(&dir.join("events.jsonl"))?;
    let mut cast = if options.cast {
        match TailFile::open(&dir.join("terminal.cast")) {
            Ok(reader) => Some(reader),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        }
    } else {
        None
    };
    let started = Instant::now();
    let mut count = 0;
    let mut writer_closed = false;
    loop {
        if options.limit.is_some_and(|max| count >= max) {
            return Ok(());
        }
        let mut progress = false;
        if let Some(row) = events.next::<EventRecord>()? {
            emit(serde_json::to_value(row)?)?;
            count += 1;
            progress = true;
        }
        if options.limit.is_none_or(|max| count < max)
            && let Some(reader) = &mut cast
            && let Some(CastRow(row)) = reader.next()?
        {
            emit(json!({"cast":row}))?;
            count += 1;
            progress = true;
        }
        if progress {
            continue;
        }
        if options.once
            || options.follow.is_some_and(|max| started.elapsed() >= max)
            || writer_closed
        {
            if !events.pending.is_empty() || cast.is_some_and(|reader| !reader.pending.is_empty()) {
                emit(json!({"truncated_tail":true}))?;
            }
            return Ok(());
        }
        writer_closed = !matches!(lock(dir, false)?, Lock::Active);
        if !writer_closed {
            thread::sleep(Duration::from_millis(25));
        }
        // Drain once after observing writer closure: its final flush could race the EOF read.
    }
}

fn brief(e: &EventRecord) -> Value {
    json!({"seq":e.seq,"event_name":e.event_name,"severity":e.severity})
}

fn read_events(dir: &(impl BundleFiles + ?Sized)) -> Result<(Vec<EventRecord>, bool)> {
    let mut batches = EventBatches::open(dir)?;
    let mut events = Vec::new();
    for batch in &mut batches {
        events.extend(batch?);
    }
    Ok((events, batches.truncated_tail()))
}

/// Ordered event batches for readers that can consume and release rows as they go.
pub struct EventBatches {
    reader: BufReader<File>,
    bytes: Vec<u8>,
    workers: usize,
    finished: bool,
    truncated: bool,
}

impl EventBatches {
    const BATCH_BYTES: usize = 2 * 1024 * 1024;

    pub fn open(source: &(impl BundleFiles + ?Sized)) -> Result<Self> {
        let file = source.open_file(Path::new("events.jsonl"))?;
        let capacity = file.metadata()?.len().min(Self::BATCH_BYTES as u64) as usize;
        Ok(Self {
            reader: BufReader::new(file),
            bytes: Vec::with_capacity(capacity),
            workers: thread::available_parallelism().map_or(1, |n| n.get().min(8)),
            finished: false,
            truncated: scan_cast(source, |_| {})?,
        })
    }

    /// After iteration, includes incomplete final rows in either event or cast stream.
    pub fn truncated_tail(&self) -> bool {
        self.truncated
    }

    fn next_batch(&mut self) -> Result<Vec<EventRecord>> {
        self.bytes.clear();
        (&mut self.reader)
            .take(Self::BATCH_BYTES as u64)
            .read_to_end(&mut self.bytes)?;
        if !self.bytes.ends_with(b"\n") {
            self.reader.read_until(b'\n', &mut self.bytes)?;
        }
        self.finished = self.reader.fill_buf()?.is_empty();
        let mut rows = Vec::new();
        let truncated = if self.bytes.len() <= 256 * 1024 {
            let (small, truncated) = parse_event_lines(&self.bytes, self.finished)?;
            rows = small;
            truncated
        } else {
            parse_batch(&self.bytes, self.workers, self.finished, &mut rows)?
        };
        self.truncated |= truncated;
        Ok(rows)
    }
}

impl Iterator for EventBatches {
    type Item = Result<Vec<EventRecord>>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let result = self.next_batch();
        match &result {
            Ok(rows) if rows.is_empty() && self.finished => return None,
            Err(_) => self.finished = true,
            _ => {}
        }
        Some(result)
    }
}

fn parse_batch(
    bytes: &[u8],
    workers: usize,
    at_end: bool,
    events: &mut Vec<EventRecord>,
) -> Result<bool> {
    thread::scope(|scope| {
        let mut jobs = Vec::new();
        let mut rest = bytes;
        let width = bytes.len().div_ceil(workers).max(512 * 1024);
        while rest.len() > width {
            let Some(newline) = rest[width..].iter().position(|b| *b == b'\n') else {
                break;
            };
            let (chunk, tail) = rest.split_at(width + newline + 1);
            if tail.is_empty() {
                break;
            }
            jobs.push(
                thread::Builder::new()
                    .spawn_scoped(scope, move || parse_event_lines(chunk, false))?,
            );
            rest = tail;
        }
        let (last, truncated) = parse_event_lines(rest, at_end)?;
        for job in jobs {
            let (rows, _) = job
                .join()
                .map_err(|_| FlightError::Invalid("event reader stopped"))??;
            events.extend(rows);
        }
        events.extend(last);
        Ok(truncated)
    })
}

fn parse_event_lines(bytes: &[u8], at_end: bool) -> Result<(Vec<EventRecord>, bool)> {
    let mut events = Vec::new();
    let mut lines = bytes.split_inclusive(|b| *b == b'\n').peekable();
    while let Some(line) = lines.next() {
        if !line.ends_with(b"\n") {
            return Ok((events, true));
        }
        match serde_json::from_slice(line) {
            Ok(row) => events.push(row),
            Err(_) if at_end && lines.peek().is_none() => return Ok((events, true)),
            Err(error) => return Err(error.into()),
        }
    }
    Ok((events, false))
}

fn details(dir: &(impl BundleFiles + ?Sized), e: &EventRecord) -> Result<Value> {
    let mut row = serde_json::to_value(e)?;
    let snapshot_seq = e
        .attrs
        .get("snapshot_seq")
        .and_then(Value::as_u64)
        .unwrap_or(e.seq);
    if let Some(screen) = scrub::read_snapshot(dir, snapshot_seq)? {
        row["screen"] = json!({"cols":screen.cols,"rows":screen.rows,"reason":screen.reason,"lines":screen.lines});
    }
    if !e.blob_refs.is_empty() {
        let mut previews = vec![];
        for id in e.blob_refs.iter().take(4) {
            let preview = scrub::read_blob_range(dir, id, 0, 512)?;
            previews.push(String::from_utf8_lossy(&preview.bytes).into_owned());
        }
        row["blob_previews"] = json!(previews);
    }
    Ok(row)
}

fn format_row(value: &Value, json_mode: bool) -> String {
    if json_mode {
        return value.to_string();
    }
    let mut fields = value.as_object().cloned().unwrap_or_default();
    let seq = fields.remove("seq").unwrap_or_default();
    let name = fields.remove("event_name").unwrap_or_default();
    let level = fields.remove("severity").unwrap_or_default();
    let mut line = format!("    #{seq} {name} ({level})");
    for (key, field) in fields {
        if field.is_null() || field.as_array().is_some_and(Vec::is_empty) {
            continue;
        }
        line.push_str(&format!(" {key}={field}"));
    }
    line
}

/// Reserve space for event names before spending the remaining budget on detail.
/// Measure the actual encoded output, including separators and the final newline.
pub fn report(
    recording: &Recording,
    indices: &[usize],
    tokens: usize,
    json_mode: bool,
) -> Result<String> {
    report_from(&recording.dir, recording, indices, tokens, json_mode)
}

/// Format a report, opening its referenced snapshots and blobs through the supplied source.
pub fn report_from(
    source: &(impl BundleFiles + ?Sized),
    recording: &Recording,
    indices: &[usize],
    tokens: usize,
    json_mode: bool,
) -> Result<String> {
    let budget = tokens.saturating_mul(4);
    let id = &recording.manifest.flight_id;
    let truncated = recording.truncated_tail;
    let envelope = |omitted| {
        if json_mode {
            (
                format!(
                    "{{\"flight_id\":\"{id}\",\"truncated_tail\":{truncated},\"omitted\":{omitted},\"events\":["
                ),
                "]}\n",
            )
        } else {
            (
                format!(
                    "## Flight {id}\n\nTruncated tail: {truncated}. Omitted events: {omitted}.\n\n"
                ),
                "\n",
            )
        }
    };
    let separator = if json_mode { "," } else { "\n" };
    let (prefix, suffix) = envelope(indices.len());
    let mut used = prefix.len() + suffix.len();
    let mut rows = vec![];
    for &index in indices {
        let row = format_row(&brief(&recording.events[index]), json_mode);
        let cost = row.len() + usize::from(!rows.is_empty());
        if used.saturating_add(cost) > budget {
            break;
        }
        used += cost;
        rows.push(row);
    }
    if rows.is_empty()
        && let Some(&anchor) = indices.first()
    {
        let seq = recording.events[anchor].seq;
        for value in [
            json!({"events":[{"seq":seq}],"truncated_tail":truncated}),
            json!({"events":[{"seq":seq}]}),
            json!(seq),
        ] {
            let line = format!("{value}\n");
            if line.len() <= budget {
                return Ok(line);
            }
        }
        return Err(FlightError::Invalid(
            "token budget cannot hold anchor sequence",
        ));
    }
    for (row, &index) in rows.iter_mut().zip(indices) {
        let event = &recording.events[index];
        let available = budget.saturating_sub(used) + row.len();
        let mut detail = details(source, event)?;
        let mut line = format_row(&detail, json_mode);
        if line.len() > available
            && let Some(fields) = detail.as_object_mut()
        {
            fields.remove("blob_previews");
            fields.remove("screen");
            line = format_row(&detail, json_mode);
        }
        if line.len() > available {
            let links = json!({"seq":event.seq,"event_name":event.event_name,"severity":event.severity,
                "cause_seq":event.cause_seq,"span_id":event.span_id,"request_id":event.request_id});
            line = format_row(&links, json_mode);
        }
        if line.len() <= available {
            used = used - row.len() + line.len();
            *row = line;
        }
    }
    let (prefix, suffix) = envelope(indices.len() - rows.len());
    let output = format!("{prefix}{}{suffix}", rows.join(separator));
    if output.len() <= budget {
        Ok(output)
    } else if budget >= 3 {
        Ok("[]\n".into())
    } else {
        Err(FlightError::Invalid("empty token budget"))
    }
}
