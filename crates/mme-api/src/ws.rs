//! WebSocket real-time signaling & traffic telemetry stream (`/api/v1/ws/events`).

use std::collections::HashSet;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use futures_util::{SinkExt, StreamExt};
use mme_core::{current_timestamp_ns, SignalingEvent};
use mme_gtpu::FlowStatsSnapshot;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::error::RecvError;
use tracing::{debug, warn};

use crate::routes::AppState;

/// Query parameters for `GET /api/v1/ws/events`.
#[derive(Debug, Default, Deserialize)]
pub struct WsEventsQuery {
    /// Comma-separated topic filter (e.g., `signaling,fsm,traffic,fault` or `all`).
    #[serde(default)]
    pub topics: Option<String>,
    /// Optional exact IMSI filter.
    #[serde(default)]
    pub imsi: Option<String>,
    /// Optional case-insensitive eNB ID filter (e.g., `0x00102`).
    #[serde(default)]
    pub enb_id: Option<String>,
}

/// Periodic 1-second S1-U traffic telemetry message emitted when `traffic` topic is subscribed.
#[derive(Debug, Clone, Serialize)]
struct TrafficTelemetryMessage {
    topic: &'static str,
    timestamp_ns: u64,
    tunnels_active: usize,
    flows: Vec<FlowStatsSnapshot>,
}

pub(crate) struct EventFilter {
    topics: Option<HashSet<String>>,
    include_traffic: bool,
    imsi: Option<String>,
    enb_id: Option<String>,
}

impl EventFilter {
    pub(crate) fn from_query(query: WsEventsQuery) -> Self {
        let parsed_topics: Option<HashSet<String>> = query.topics.and_then(|raw| {
            let set: HashSet<String> = raw
                .split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect();
            if set.is_empty() {
                None
            } else {
                Some(set)
            }
        });

        let include_traffic = parsed_topics.as_ref().is_some_and(|set| {
            set.contains("traffic") || set.contains("all") || set.contains("*")
        });

        let imsi = query
            .imsi
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let enb_id = query
            .enb_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Self {
            topics: parsed_topics,
            include_traffic,
            imsi,
            enb_id,
        }
    }

    pub(crate) fn matches_signaling(&self, ev: &SignalingEvent) -> bool {
        if let Some(ref set) = self.topics {
            if !set.contains("all") && !set.contains("*") {
                let ev_topic = ev.topic.to_ascii_lowercase();
                let direct_match = set.contains(&ev_topic);
                let signaling_alias = set.contains("signaling")
                    && matches!(ev_topic.as_str(), "s1ap" | "nas" | "signaling" | "endc");
                let fsm_alias = set.contains("fsm")
                    && matches!(ev_topic.as_str(), "enb" | "ue" | "fsm" | "endc");
                if !direct_match && !signaling_alias && !fsm_alias {
                    return false;
                }
            }
        }

        if let Some(ref want_imsi) = self.imsi {
            if ev.imsi.as_deref() != Some(want_imsi.as_str()) {
                return false;
            }
        }

        if let Some(ref want_enb) = self.enb_id {
            let matched = ev
                .enb_id
                .as_deref()
                .is_some_and(|actual| actual.eq_ignore_ascii_case(want_enb));
            if !matched {
                return false;
            }
        }

        true
    }
}

/// `GET /api/v1/ws/events` — upgrades to WebSocket and streams real-time signaling/traffic events.
pub async fn ws_events_handler(
    ws: WebSocketUpgrade,
    Query(query): Query<WsEventsQuery>,
    State(state): State<AppState>,
) -> impl IntoResponse {
    let filter = EventFilter::from_query(query);
    ws.on_upgrade(move |socket| handle_ws_connection(socket, state, filter))
}

async fn handle_ws_connection(socket: WebSocket, state: AppState, filter: EventFilter) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut events_rx = state.engine.subscribe_events();
    let mut traffic_ticker = tokio::time::interval(Duration::from_secs(1));
    traffic_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    debug!(
        include_traffic = filter.include_traffic,
        imsi = ?filter.imsi,
        enb_id = ?filter.enb_id,
        "WebSocket event stream subscriber connected"
    );

    loop {
        tokio::select! {
            biased;
            incoming = ws_rx.next() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if ws_tx.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        break;
                    }
                    Some(Ok(_)) => {
                        // Ignore client text/binary/pong frames.
                    }
                    Some(Err(err)) => {
                        debug!(error = %err, "WebSocket receive error; closing subscriber");
                        break;
                    }
                }
            }
            recv_res = events_rx.recv() => {
                match recv_res {
                    Ok(ev) => {
                        if !filter.matches_signaling(&ev) {
                            continue;
                        }
                        match serde_json::to_string(&ev) {
                            Ok(payload) => {
                                if ws_tx.send(Message::Text(payload)).await.is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "failed to serialize SignalingEvent for WebSocket");
                            }
                        }
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        warn!(skipped, "WebSocket subscriber lagged behind signaling broadcast bus");
                    }
                    Err(RecvError::Closed) => {
                        break;
                    }
                }
            }
            _ = traffic_ticker.tick(), if filter.include_traffic => {
                let mut flows = state.engine.gtpu().list_flows();
                flows.sort_by_key(|f| f.flow_id);
                let msg = TrafficTelemetryMessage {
                    topic: "traffic",
                    timestamp_ns: current_timestamp_ns(),
                    tunnels_active: state.engine.gtpu().tunnels().len(),
                    flows,
                };
                match serde_json::to_string(&msg) {
                    Ok(payload) => {
                        if ws_tx.send(Message::Text(payload)).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "failed to serialize traffic telemetry snapshot");
                    }
                }
            }
        }
    }

    let _ = ws_tx.close().await;
    debug!("WebSocket event stream subscriber disconnected");
}
