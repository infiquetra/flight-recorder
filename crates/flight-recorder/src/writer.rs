use crate::{
    CastEvent, Event, FlightConfig, FlightError, FlightMode, FlightRedactor, Manifest, PinReason,
    RedactedEvent, RingPolicy, blobs,
    bundle::{new_file, now_ms, private_dir, random_id},
    cast::{Cast, line},
    ring::{self, RingReport},
};
use std::{
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

const CAPACITY: usize = 4096;
const RECENT_MARKS: usize = 16;
const PANIC_BUDGET: Duration = Duration::from_millis(250);

#[derive(Default)]
struct Status {
    closed: AtomicBool,
    degraded: AtomicU8,
    drops: AtomicU64,
}

struct Disk {
    _lock: File,
    dir: PathBuf,
    manifest: Manifest,
    events: BufWriter<File>,
    cast: Option<Cast>,
    last_seq: u64,
}

impl Disk {
    fn open(root: &Path, config: &FlightConfig) -> Result<Self, FlightError> {
        private_dir(root, true)?;
        let id = random_id()?;
        let dir = root.join(&id);
        private_dir(&dir, false)?;
        let result = (|| {
            let lock = new_file(&dir.join(".active.lock"))?;
            lock.try_lock().map_err(io::Error::from)?;
            let manifest = Manifest::new(id, config);
            let events = BufWriter::new(new_file(&dir.join("events.jsonl"))?);
            let cast = if config.mode == FlightMode::Full {
                private_dir(&dir.join("blobs"), false)?;
                private_dir(&dir.join("snapshots"), false)?;
                config
                    .cast
                    .then(|| Cast::open(&dir, config.terminal, manifest.started_at_ms))
                    .transpose()?
            } else {
                None
            };
            manifest.save(&dir)?;
            Ok(Self {
                _lock: lock,
                dir: dir.clone(),
                manifest,
                events,
                cast,
                last_seq: 0,
            })
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(dir);
        }
        result
    }

    fn append(&mut self, seq: u64, mut event: RedactedEvent) -> Result<(), FlightError> {
        for blob in event.blobs {
            event
                .record
                .blob_refs
                .push(blobs::store(&self.dir.join("blobs"), &blob)?);
        }
        if let Some(snapshot) = event.snapshot {
            snapshot.save(&self.dir.join(format!("snapshots/{seq}.json.gz")))?;
            if let Some(attrs) = event.record.attrs.as_object_mut() {
                attrs.insert("snapshot_seq".into(), seq.into());
            }
        }
        if let (Some(cast), Some(item)) = (&mut self.cast, event.cast) {
            cast.write(event.record.ts_ms, item)?;
        }
        event.record.seq = seq;
        line(&mut self.events, &event.record)?;
        self.last_seq = seq;
        self.manifest.event_count += 1;
        if event.has_error {
            self.manifest.first_error_seq.get_or_insert(seq);
        }
        if let Some(reason) = event.pin {
            self.manifest.pin(reason);
            if reason == PinReason::UserMark {
                if self.manifest.marks.len() == RECENT_MARKS {
                    self.manifest.marks.remove(0);
                }
                self.manifest.marks.push(seq);
            }
            self.events.flush()?;
            self.manifest.save(&self.dir)?;
        }
        Ok(())
    }

    fn drops(&mut self, seq: u64, n: u64) -> Result<(), FlightError> {
        if n != 0 {
            self.manifest.dropped_events += n;
            let mut event = Event::trigger(PinReason::DroppedEvents);
            event.attrs = serde_json::json!({"dropped_count": n});
            self.append(seq, FlightRedactor::event(event, self.manifest.mode))?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), FlightError> {
        self.events.flush()?;
        if let Some(cast) = &mut self.cast {
            cast.flush()?;
        }
        self.manifest.save(&self.dir)
    }

    fn end(&mut self, exit: Option<i32>) -> Result<(), FlightError> {
        let now = now_ms();
        self.manifest.ended_at_ms = Some(now);
        self.manifest.exit_code = exit;
        if let Some(code) = exit {
            if code != 0 {
                self.manifest.pin(PinReason::NonZeroExit);
            }
            if let Some(cast) = &mut self.cast {
                cast.write(now, CastEvent::Exit(code))?;
            }
        }
        self.flush()
    }
}

enum Item {
    Event(Box<RedactedEvent>),
    Flush {
        panic: Option<Box<RedactedEvent>>,
        ack: mpsc::Sender<()>,
    },
    Finish {
        code: i32,
        signal_ack: Option<mpsc::Sender<()>>,
    },
}

struct Packet {
    first_seq: u64,
    drops: u64,
    item: Item,
}

fn run(
    mut disk: Disk,
    receiver: mpsc::Receiver<Packet>,
    status: &Status,
    root: &Path,
    policy: RingPolicy,
) -> Result<RingReport, FlightError> {
    let mut exit = None;
    let mut end_ack = None;
    loop {
        let packet = match receiver.try_recv() {
            Ok(packet) => packet,
            Err(mpsc::TryRecvError::Empty) => {
                // Make the tail visible before waiting for input. Bursts share file writes.
                disk.events.flush()?;
                let Ok(packet) = receiver.recv() else {
                    break;
                };
                packet
            }
            Err(mpsc::TryRecvError::Disconnected) => break,
        };
        disk.drops(packet.first_seq, packet.drops)?;
        let seq = packet.first_seq + u64::from(packet.drops != 0);
        match packet.item {
            Item::Event(event) => disk.append(seq, *event)?,
            Item::Flush { panic, ack } => {
                if let Some(event) = panic {
                    disk.append(seq, *event)?;
                }
                disk.flush()?;
                let _ = ack.send(());
            }
            Item::Finish { code, signal_ack } => {
                if signal_ack.is_some() {
                    let mut event = Event::new("runtime.signal");
                    event.attrs = serde_json::json!({"exit_code":code});
                    disk.append(seq, FlightRedactor::event(event, disk.manifest.mode))?;
                }
                end_ack = signal_ack;
                exit = Some(code);
                break;
            }
        }
    }
    disk.drops(disk.last_seq + 1, status.drops.swap(0, Ordering::Relaxed))?;
    disk.end(exit)?;
    drop(disk); // Release the active lock before accounting for this flight.
    if let Some(ack) = end_ack {
        let _ = ack.send(());
    }
    ring::cleanup(root, policy)
}

pub struct FlightWriter {
    sender: Option<SyncSender<Packet>>,
    worker: Mutex<Option<thread::JoinHandle<Result<RingReport, FlightError>>>>,
    status: Arc<Status>,
    next_seq: Mutex<u64>,
    dir: Option<PathBuf>,
    mode: FlightMode,
}

impl FlightWriter {
    pub fn open(root: &Path, config: FlightConfig) -> Self {
        Self::with_capacity(root, config, CAPACITY)
    }

    fn with_capacity(root: &Path, config: FlightConfig, capacity: usize) -> Self {
        let mut writer = Self {
            sender: None,
            worker: Mutex::new(None),
            status: Arc::default(),
            next_seq: Mutex::new(1),
            dir: None,
            mode: config.mode,
        };
        if config.mode == FlightMode::Off {
            return writer;
        }
        let start = (|| -> Result<(), FlightError> {
            let disk = Disk::open(root, &config)?;
            let dir = disk.dir.clone();
            let root = root.to_owned();
            let (tx, rx) = mpsc::sync_channel(capacity);
            let status = writer.status.clone();
            let worker = thread::Builder::new()
                .name("flight-recorder".into())
                .spawn(move || {
                    let result = run(disk, rx, &status, &root, config.ring);
                    if result.is_err() {
                        status.degraded.store(1, Ordering::Release);
                    }
                    result
                })?;
            writer.sender = Some(tx);
            writer.worker = Mutex::new(Some(worker));
            writer.dir = Some(dir);
            Ok(())
        })();
        if start.is_err() {
            writer.status.degraded.store(1, Ordering::Release);
        }
        writer
    }

    pub fn path(&self) -> Option<&Path> {
        self.dir.as_deref()
    }
    pub fn id(&self) -> Option<&str> {
        self.path()?.file_name()?.to_str()
    }
    pub fn mode(&self) -> FlightMode {
        self.mode
    }

    /// Returns the sequence number for a later cause_seq, or None when not queued.
    pub fn enqueue(&self, mut event: RedactedEvent) -> Option<u64> {
        let tx = self.sender.as_ref()?;
        event.for_writer(self.mode);
        self.try_packet(tx, Item::Event(Box::new(event))).ok()
    }

    // Assign sequence numbers in queue order. Never wait for space or disk I/O under the lock.
    fn try_packet(&self, tx: &SyncSender<Packet>, item: Item) -> Result<u64, Item> {
        let data = matches!(item, Item::Event(_));
        let mut next = if data {
            self.next_seq.lock().unwrap_or_else(|e| e.into_inner())
        } else {
            // A flush retries until its deadline, including during panic teardown.
            match self.next_seq.try_lock() {
                Ok(next) => next,
                Err(_) => return Err(item),
            }
        };
        if self.status.closed.load(Ordering::Acquire) {
            return Err(item);
        }
        let drops = self.status.drops.swap(0, Ordering::Relaxed);
        let seq = *next + u64::from(drops != 0);
        let consumes_seq = data || matches!(item, Item::Flush { panic: Some(_), .. });
        let finishing = matches!(item, Item::Finish { .. });
        match tx.try_send(Packet {
            first_seq: *next,
            drops,
            item,
        }) {
            Ok(()) => {
                if finishing {
                    self.status.closed.store(true, Ordering::Release);
                }
                *next = seq + u64::from(consumes_seq);
                Ok(seq)
            }
            Err(TrySendError::Full(p)) => {
                self.status
                    .drops
                    .fetch_add(drops + u64::from(data), Ordering::Relaxed);
                Err(p.item)
            }
            Err(TrySendError::Disconnected(p)) => Err(p.item),
        }
    }

    pub fn take_degraded_notice(&self) -> Option<String> {
        self.status
            .degraded
            .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| "Flight recording stopped after a storage error.".to_string())
    }

    pub fn flush_within(&self, budget: Duration) -> bool {
        self.control_within(budget, |ack| Item::Flush { panic: None, ack })
    }

    /// Call after terminal restoration. Records a structural crash and pins the flight.
    pub fn record_panic(&self) -> bool {
        self.record_panic_event(
            FlightRedactor::event(Event::trigger(PinReason::Panic), self.mode),
            PANIC_BUDGET,
        )
    }

    pub fn record_panic_event(&self, mut event: RedactedEvent, budget: Duration) -> bool {
        event.for_writer(self.mode);
        event.pin = Some(PinReason::Panic);
        self.control_within(budget.min(PANIC_BUDGET), |ack| Item::Flush {
            panic: Some(Box::new(event)),
            ack,
        })
    }

    /// Publish the signal exit status after terminal restoration. Retention runs after acknowledgement.
    pub fn finish_signal_within(&self, code: i32, budget: Duration) -> bool {
        self.control_within(budget.min(PANIC_BUDGET), |ack| Item::Finish {
            code,
            signal_ack: Some(ack),
        })
    }

    fn control_within(
        &self,
        budget: Duration,
        control: impl FnOnce(mpsc::Sender<()>) -> Item,
    ) -> bool {
        let Some(tx) = &self.sender else {
            return self.mode == FlightMode::Off;
        };
        let start = Instant::now();
        let (ack, done) = mpsc::channel();
        let mut item = control(ack);
        loop {
            if self.status.degraded.load(Ordering::Acquire) != 0 || start.elapsed() >= budget {
                return false;
            }
            match self.try_packet(tx, item) {
                Ok(_) => {
                    return done
                        .recv_timeout(budget.saturating_sub(start.elapsed()))
                        .is_ok();
                }
                Err(retry) => item = retry,
            }
            thread::park_timeout(
                Duration::from_millis(1).min(budget.saturating_sub(start.elapsed())),
            );
        }
    }

    /// Normal shutdown drains the queue and runs retention. Crash paths use the bounded flush.
    pub fn finish(&self, exit: i32) -> Result<RingReport, FlightError> {
        let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = &self.sender
            && !self.status.closed.swap(true, Ordering::AcqRel)
        {
            let next = *self.next_seq.lock().unwrap_or_else(|e| e.into_inner());
            let _ = tx.send(Packet {
                first_seq: next,
                drops: self.status.drops.swap(0, Ordering::Relaxed),
                item: Item::Finish {
                    code: exit,
                    signal_ack: None,
                },
            });
        }
        match worker.take() {
            Some(worker) => worker
                .join()
                .map_err(|_| FlightError::Invalid("flight writer stopped"))?,
            None if self.mode == FlightMode::Off => Ok(RingReport::default()),
            None => Err(FlightError::Invalid("flight writer unavailable")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CellStyle, EventRecord, Geometry, ScreenSnapshot};
    use serde_json::{Value, json};
    use std::io::Read;

    fn rows(dir: &Path) -> Vec<EventRecord> {
        fs::read_to_string(dir.join("events.jsonl"))
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect()
    }

    fn screen() -> ScreenSnapshot {
        ScreenSnapshot {
            cols: 20,
            rows: 2,
            reason: "mark".into(),
            lines: vec!["<ok> &".into(), "done".into()],
            styles: vec![CellStyle {
                row: 0,
                col: 1,
                width: 1,
                bold: true,
                foreground: [1, 2, 3],
                background: [4, 5, 6],
            }],
        }
    }

    #[test]
    fn full_bundle_links_artifacts_marks_and_crash_to_event_rows() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("flights");
        let config = FlightConfig {
            parent_flight_id: Some("a".repeat(32)),
            seat: Some("local-1".into()),
            git_commit: Some("1234567"),
            ..Default::default()
        };
        let writer = FlightWriter::open(&root, config);
        let dir = writer.path().unwrap().to_owned();
        let mode = writer.mode();
        let mut output = Event::new("output");
        let start = output.ts_ms;
        output.errors = vec![json!({"password":"confidential"})];
        let seq = writer
            .enqueue(
                FlightRedactor::event(output, mode).with_cast(CastEvent::Output("hello".into())),
            )
            .unwrap();
        let mut resize = Event::new("resize");
        resize.ts_ms = start + 100;
        resize.cause_seq = Some(seq);
        writer
            .enqueue(
                FlightRedactor::event(resize, mode).with_cast(CastEvent::Resize(Geometry {
                    cols: 100,
                    rows: 30,
                })),
            )
            .unwrap();
        let mut mark = Event::new("mark");
        mark.ts_ms = start + 350;
        mark.pin = Some(PinReason::UserMark);
        let mark_seq = writer
            .enqueue(
                FlightRedactor::event(mark, mode)
                    .with_blob(FlightRedactor::json_blob(&json!({"field":"ok"})))
                    .with_snapshot(screen())
                    .with_cast(CastEvent::Marker("here".into())),
            )
            .unwrap();
        assert!(writer.record_panic());
        let live = Manifest::read(&dir).unwrap();
        assert!(live.ended_at_ms.is_none() && live.pin_reasons.contains(&PinReason::Panic));
        writer.finish(7).unwrap();
        let recorded = rows(&dir);
        assert_eq!(recorded.len(), 4);
        assert_eq!(recorded[0].errors[0]["password"], "[redacted]");
        assert_eq!(recorded[1].cause_seq, Some(seq));
        assert_eq!(recorded[2].seq, mark_seq);
        let blob = dir.join("blobs").join(&recorded[2].blob_refs[0]);
        assert_eq!(fs::read(&blob).unwrap(), br#"{"field":"ok"}"#);
        let path = dir.join(format!("snapshots/{mark_seq}.json.gz"));
        let mut text = String::new();
        flate2::read::GzDecoder::new(File::open(&path).unwrap())
            .read_to_string(&mut text)
            .unwrap();
        let snapshot: ScreenSnapshot = serde_json::from_str(&text).unwrap();
        let svg = snapshot.to_svg();
        for needle in [
            "&lt;", "&gt;", "&amp;", "bold", "#010203", "#040506", "done",
        ] {
            assert!(svg.contains(needle));
        }
        let cast: Vec<Value> = fs::read_to_string(dir.join("terminal.cast"))
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(cast[0]["version"], 3);
        assert_eq!(cast[0]["term"], json!({"cols":80,"rows":24}));
        assert_eq!(cast[1][1], "o");
        assert_eq!(cast[2], json!([0.1, "r", "100x30"]));
        assert_eq!(cast[3], json!([0.25, "m", "here"]));
        assert_eq!(cast[4][1], "x");
        assert_eq!(cast[4][2], "7");
        let m = Manifest::read(&dir).unwrap();
        assert_eq!(m.first_error_seq, Some(seq));
        assert_eq!(m.marks, [mark_seq]);
        assert_eq!(m.exit_code, Some(7));
        assert_eq!(m.event_count, 4);
        assert_eq!(
            m.pin_reasons,
            [
                PinReason::UserMark,
                PinReason::Panic,
                PinReason::NonZeroExit
            ]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [root, dir.clone(), dir.join("blobs"), dir.join("snapshots")] {
                assert_eq!(fs::metadata(d).unwrap().permissions().mode() & 0o777, 0o700);
            }
            for f in [
                path,
                blob,
                dir.join("manifest.json"),
                dir.join(".active.lock"),
                dir.join("terminal.cast"),
                dir.join("events.jsonl"),
            ] {
                assert_eq!(fs::metadata(f).unwrap().permissions().mode() & 0o777, 0o600);
            }
        }
    }

    #[test]
    fn metadata_allows_only_structural_fields_even_for_full_mode_input() {
        let home = tempfile::tempdir().unwrap();
        let writer = FlightWriter::open(
            home.path(),
            FlightConfig {
                mode: FlightMode::Metadata,
                ..Default::default()
            },
        );
        let dir = writer.path().unwrap().to_owned();
        for mode in [FlightMode::Metadata, FlightMode::Full] {
            let mut event = Event::new("request");
            event.attrs = json!({"cols":20,"http_status":418,"exit_code":"private prose","no":"private prose"});
            event.attrs["turn_id"] = json!("private prose");
            event.request_id = Some("private prose".into());
            event.overlay = Some("picker");
            event.action = Some("submit");
            event.error_kind = Some("timeout");
            event.span_id = Some(23);
            event.effects = vec![json!("private prose")];
            event.errors = event.effects.clone();
            event.notices = event.effects.clone();
            writer
                .enqueue(
                    FlightRedactor::event(event, mode)
                        .with_blob(FlightRedactor::blob("private prose"))
                        .with_snapshot(screen())
                        .with_cast(CastEvent::Output("private prose".into())),
                )
                .unwrap();
        }
        writer.finish(0).unwrap();
        let data = fs::read_to_string(dir.join("events.jsonl")).unwrap();
        assert!(!data.contains("private prose"));
        let events = rows(&dir);
        assert_eq!(
            events[0].attrs,
            json!({"cols":20,"http_status":418,"action":"submit","overlay":"picker","error_kind":"timeout",
                   "turn_id": events[0].request_id})
        );
        for event in &events {
            assert_eq!(event.attrs["cols"], 20);
            assert_eq!(event.attrs["turn_id"], json!(event.request_id));
            assert_eq!(event.span_id, Some(23));
            assert!(
                event.errors.is_empty()
                    && event.effects.is_empty()
                    && event.notices.is_empty()
                    && event.blob_refs.is_empty()
            );
        }
        assert_eq!(events[0].request_id, events[1].request_id);
        assert_eq!(fs::read_dir(dir).unwrap().count(), 3);
    }

    #[test]
    fn off_and_unwritable_store_keep_the_caller_running() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("unused");
        let off = FlightWriter::open(
            &path,
            FlightConfig {
                mode: FlightMode::Off,
                ..Default::default()
            },
        );
        assert!(off.flush_within(Duration::ZERO));
        assert!(off.take_degraded_notice().is_none());
        off.finish(0).unwrap();
        assert!(!path.exists());
        fs::write(&path, "file").unwrap();
        let writer = FlightWriter::open(&path, FlightConfig::default());
        assert!(writer.take_degraded_notice().is_some());
        assert!(writer.take_degraded_notice().is_none());
        assert!(!writer.record_panic());
        assert!(
            writer
                .enqueue(FlightRedactor::event(Event::new("test"), writer.mode()))
                .is_none()
        );
        assert!(writer.finish(0).is_err());
    }

    #[test]
    fn midflight_write_error_has_one_notice() {
        let home = tempfile::tempdir().unwrap();
        let w = FlightWriter::open(home.path(), FlightConfig::default());
        let dir = w.path().unwrap().join("snapshots");
        fs::remove_dir(&dir).unwrap();
        fs::write(&dir, "occupied").unwrap();
        w.enqueue(FlightRedactor::event(Event::new("snap"), w.mode()).with_snapshot(screen()))
            .unwrap();
        assert!(!w.flush_within(PANIC_BUDGET));
        // A queued acknowledgement is dropped as the worker returns its error.
        let deadline = Instant::now() + Duration::from_secs(2);
        while w.status.degraded.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
            thread::yield_now();
        }
        assert!(w.take_degraded_notice().is_some());
        assert!(w.take_degraded_notice().is_none());
        assert!(w.finish(0).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn disk_full_propagates_storage_error_from_append() {
        let home = tempfile::tempdir().unwrap();
        let mut disk = Disk::open(home.path(), &FlightConfig::default()).unwrap();
        disk.events =
            BufWriter::with_capacity(0, File::options().write(true).open("/dev/full").unwrap());
        let err = disk
            .append(
                1,
                FlightRedactor::event(Event::new("test"), FlightMode::Full),
            )
            .unwrap_err();
        assert!(matches!(err, FlightError::Io(e) if e.kind() == io::ErrorKind::StorageFull));
    }

    #[test]
    fn concurrent_producers_fill_available_slots_in_sequence_order() {
        const PRODUCERS: usize = 8;
        const EVENTS: usize = 128;
        let home = tempfile::tempdir().unwrap();
        let writer =
            FlightWriter::with_capacity(home.path(), FlightConfig::default(), PRODUCERS * EVENTS);
        let dir = writer.path().unwrap().to_owned();
        let start = std::sync::Barrier::new(PRODUCERS);
        thread::scope(|scope| {
            for _ in 0..PRODUCERS {
                let (writer, start) = (&writer, &start);
                scope.spawn(move || {
                    let events: Vec<_> = (0..EVENTS)
                        .map(|_| FlightRedactor::event(Event::new("sample"), writer.mode()))
                        .collect();
                    start.wait();
                    for event in events {
                        writer
                            .enqueue(event)
                            .expect("queue has room for every event");
                    }
                });
            }
        });
        writer.finish(0).unwrap();
        let manifest = Manifest::read(&dir).unwrap();
        assert_eq!(manifest.dropped_events, 0);
        assert!(!manifest.pinned);
        let recorded = rows(&dir);
        assert_eq!(recorded.len(), PRODUCERS * EVENTS);
        for (index, row) in recorded.iter().enumerate() {
            assert_eq!(row.seq, index as u64 + 1);
        }
    }

    #[test]
    fn signal_acknowledges_published_exit_without_waiting_for_retention() {
        let home = tempfile::tempdir().unwrap();
        let writer = FlightWriter::open(home.path(), FlightConfig::default());
        let lock = new_file(&home.path().join(".ring.lock")).unwrap();
        lock.lock().unwrap();
        assert!(writer.finish_signal_within(143, PANIC_BUDGET));
        let dir = writer.path().unwrap();
        let manifest = Manifest::read(dir).unwrap();
        assert_eq!(manifest.exit_code, Some(143));
        assert!(manifest.pin_reasons.contains(&PinReason::NonZeroExit));
        assert_eq!(rows(dir).last().unwrap().event_name, "runtime.signal");
        drop(lock);
        writer.finish(143).unwrap();
    }

    #[test]
    fn saturated_queue_reports_loss_and_preserves_causal_sequence_numbers() {
        let home = tempfile::tempdir().unwrap();
        let mut w = FlightWriter::open(home.path(), FlightConfig::default());
        let dir = w.path().unwrap().to_owned();
        // Hold the real worker's sender while deterministically filling a one-slot queue.
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = w.sender.replace(tx).unwrap();
        let event = || FlightRedactor::event(Event::new("sample"), FlightMode::Full);
        assert_eq!(w.enqueue(event()), Some(1));
        assert!(w.enqueue(event()).is_none());
        let deadline = Duration::from_millis(20);
        let started = Instant::now();
        assert!(!w.flush_within(deadline));
        assert!(started.elapsed() < PANIC_BUDGET);
        worker.send(rx.recv().unwrap()).unwrap();
        w.sender = Some(worker);
        assert_eq!(w.enqueue(event()), Some(3));
        w.finish(0).unwrap();
        let recorded = rows(&dir);
        assert_eq!(recorded[1].event_name, "flight.dropped");
        assert_eq!(recorded[1].attrs["dropped_count"], 1);
        assert_eq!(recorded[2].seq, 3);
        let manifest = Manifest::read(&dir).unwrap();
        assert_eq!(manifest.dropped_events, 1);
        assert_eq!(manifest.pin_reasons, [PinReason::DroppedEvents]);
    }

    #[test]
    fn enqueue_p99_stays_under_half_a_millisecond() {
        let home = tempfile::tempdir().unwrap();
        let w = FlightWriter::open(home.path(), FlightConfig::default());
        let mut timings = Vec::new();
        for i in 0..1_000 {
            let mut event = Event::new("key");
            event.attrs = json!({"len_after":i});
            let start = Instant::now();
            w.enqueue(FlightRedactor::event(event, w.mode())).unwrap();
            timings.push(start.elapsed());
        }
        let start = Instant::now();
        assert!(w.flush_within(PANIC_BUDGET));
        assert!(start.elapsed() <= PANIC_BUDGET);
        timings.sort_unstable();
        eprintln!(
            "1000 events, p99 {:?}, flush {:?}",
            timings[989],
            start.elapsed()
        );
        assert!(timings[989] < Duration::from_micros(500));
        w.finish(0).unwrap();
    }
}
