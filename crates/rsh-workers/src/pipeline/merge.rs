//! Routing onto lanes and restoring the global order between segments.
//!
//! A [`Router`] sends each item to the lane of its key and records the choice in a route log;
//! ticks and barriers go to every lane. The merger after the segment reads the route log in
//! order and takes exactly one output from the named lane (or one from every lane), so the
//! stream leaving a segment is in the same order as the stream entering it, while lanes run in
//! parallel. Every lane answers each input with exactly one output.

use std::sync::Arc;

use tokio::sync::mpsc;

use crate::item::WorkItem;
use crate::metrics::Metrics;
use crate::partition::Partition;

/// A barrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BarrierInfo {
    pub id: u64,
    pub last: bool,
}

/// Lane input.
#[derive(Debug)]
pub(crate) enum Msg {
    Item(Box<WorkItem>),
    Tick { seq: u64, floor: i64 },
    Barrier(BarrierInfo),
}

/// Lane output: one per input.
#[derive(Debug)]
pub(crate) enum LaneOut {
    Items(Vec<WorkItem>),
    Tick {
        seq: u64,
        floor: i64,
        items: Vec<WorkItem>,
    },
    Barrier(BarrierInfo),
}

/// What reaches the commit task.
#[derive(Debug)]
pub(crate) enum Final {
    Item(Box<WorkItem>),
    Barrier(BarrierInfo),
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Route {
    One(usize),
    All,
}

/// The pipeline stopped (a channel closed).
#[derive(Debug)]
pub(crate) struct Closed;

pub(crate) struct Router {
    pub segment: usize,
    pub partition: Partition,
    pub seed: u64,
    pub lanes: Vec<mpsc::Sender<Msg>>,
    pub log: mpsc::Sender<Route>,
    pub metrics: Arc<Metrics>,
    pub sent: u64,
}

impl Router {
    pub async fn item(&mut self, item: WorkItem) -> Result<(), Closed> {
        let lane = item
            .hints
            .lane(self.partition, self.lanes.len(), self.seed)
            .min(self.lanes.len().saturating_sub(1));
        let tx = self.lanes.get(lane).ok_or(Closed)?;
        tx.send(Msg::Item(Box::new(item)))
            .await
            .map_err(|_| Closed)?;
        self.log.send(Route::One(lane)).await.map_err(|_| Closed)?;
        self.sent = self.sent.wrapping_add(1);
        if self.sent.is_multiple_of(64) {
            self.sample_depth();
        }
        Ok(())
    }

    pub async fn tick(&mut self, seq: u64, floor: i64) -> Result<(), Closed> {
        for tx in &self.lanes {
            tx.send(Msg::Tick { seq, floor })
                .await
                .map_err(|_| Closed)?;
        }
        self.log.send(Route::All).await.map_err(|_| Closed)?;
        self.sample_depth();
        Ok(())
    }

    pub async fn barrier(&mut self, b: BarrierInfo) -> Result<(), Closed> {
        for tx in &self.lanes {
            tx.send(Msg::Barrier(b)).await.map_err(|_| Closed)?;
        }
        self.log.send(Route::All).await.map_err(|_| Closed)?;
        Ok(())
    }

    fn sample_depth(&self) {
        let seg = self.segment.to_string();
        for (i, tx) in self.lanes.iter().enumerate() {
            let depth = tx.max_capacity().saturating_sub(tx.capacity());
            self.metrics
                .queue_depth
                .set(&[&seg, &i.to_string()], depth as f64);
        }
    }
}

/// Where a merger sends its ordered output.
pub(crate) enum Downstream {
    Segment(Router),
    Commit(mpsc::Sender<Final>),
}

impl Downstream {
    async fn item(&mut self, item: WorkItem) -> Result<(), Closed> {
        match self {
            Downstream::Segment(r) => r.item(item).await,
            Downstream::Commit(tx) => tx
                .send(Final::Item(Box::new(item)))
                .await
                .map_err(|_| Closed),
        }
    }

    async fn tick(&mut self, seq: u64, floor: i64) -> Result<(), Closed> {
        match self {
            Downstream::Segment(r) => r.tick(seq, floor).await,
            Downstream::Commit(_) => Ok(()),
        }
    }

    async fn barrier(&mut self, b: BarrierInfo) -> Result<(), Closed> {
        match self {
            Downstream::Segment(r) => r.barrier(b).await,
            Downstream::Commit(tx) => tx.send(Final::Barrier(b)).await.map_err(|_| Closed),
        }
    }
}

/// Runs the merger after one segment until the route log closes.
pub(crate) async fn run_merger(
    mut log: mpsc::Receiver<Route>,
    mut outs: Vec<mpsc::Receiver<LaneOut>>,
    mut down: Downstream,
) -> Result<(), String> {
    while let Some(route) = log.recv().await {
        match route {
            Route::One(lane) => {
                let rx = outs
                    .get_mut(lane)
                    .ok_or_else(|| format!("route to missing lane {lane}"))?;
                let out = rx
                    .recv()
                    .await
                    .ok_or_else(|| format!("lane {lane} stopped"))?;
                match out {
                    LaneOut::Items(items) => {
                        for it in items {
                            down.item(it).await.map_err(|_| "downstream closed")?;
                        }
                    }
                    other => return Err(format!("lane {lane}: expected items, got {other:?}")),
                }
            }
            Route::All => {
                let mut tick: Option<(u64, i64)> = None;
                let mut barrier: Option<BarrierInfo> = None;
                let mut carried: Vec<WorkItem> = Vec::new();
                for (lane, rx) in outs.iter_mut().enumerate() {
                    let out = rx
                        .recv()
                        .await
                        .ok_or_else(|| format!("lane {lane} stopped"))?;
                    match out {
                        LaneOut::Tick { seq, floor, items } => {
                            tick = Some((seq, floor));
                            carried.extend(items);
                        }
                        LaneOut::Barrier(b) => barrier = Some(b),
                        LaneOut::Items(_) => {
                            return Err(format!("lane {lane}: expected a broadcast answer"));
                        }
                    }
                }
                for it in carried {
                    down.item(it).await.map_err(|_| "downstream closed")?;
                }
                if let Some((seq, floor)) = tick {
                    down.tick(seq, floor)
                        .await
                        .map_err(|_| "downstream closed")?;
                }
                if let Some(b) = barrier {
                    down.barrier(b).await.map_err(|_| "downstream closed")?;
                }
            }
        }
    }
    Ok(())
}
