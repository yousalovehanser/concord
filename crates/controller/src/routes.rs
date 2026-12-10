use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use concord_api::{Control, ControlService, DelayTarget, Delivery, Origin, Reload};
use concord_common::Tasks;
use concord_proto::types::{
    ConnectionCloseParams, CoreEvent, DelayRunEvent, DnsQueryParams, Empty, EventsWatchParams,
    GeoUpdateParams, ProviderKind, ProviderNameParams, ProxySelectParams, ProxyStatesParams,
    ResourceKind, ResourcePhase,
};
use concord_proto::{ApiError, ErrorData, MAX_MESSAGE};
use futures_util::StreamExt;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body as _, Incoming};
use serde_json::{Map, Value, json};
use tokio::time::timeout;

use crate::http::{
    Body, ConfigSource, Object, bad_request, empty, error, file, json, not_found, query, segments,
    statuses, unsupported,
};
use crate::patch::Patch;
use crate::shapes::{self, Catalog};
use crate::{CLIENT_TIMEOUT, stream};

const DEFAULT_CONNECTIONS_INTERVAL_MS: u64 = 1000;

pub struct Routes {
    pub control: Arc<Control>,
    pub sessions: Tasks,
}

impl Routes {
    pub async fn handle(&self, request: Request<Incoming>) -> Response<Body> {
        let method = request.method().clone();
        let path = segments(request.uri().path());
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        match (&method, path.as_slice()) {
            (&Method::GET, []) => {
                json(&json!({ "hello": self.control.info().server.implementation }))
            }
            (&Method::GET, ["version"]) => json(&json!({
                "meta": true,
                "version": format!("v{}", self.control.info().server.version),
            })),
            (&Method::GET, ["traffic"]) => {
                let values = stream::traffic(&self.control).await;
                stream::respond(request, values, &self.sessions)
            }
            (&Method::GET, ["memory"]) => {
                let values = stream::memory(self.control.clone());
                stream::respond(request, values, &self.sessions)
            }
            (&Method::GET, ["logs"]) => self.logs(request).await,
            (&Method::GET, ["zxsec"]) => self.zxsec(),
            (&Method::POST, ["zxsec", "reset"]) => self.zxsec_reset(),
            (&Method::GET, ["zxsec", "bench"]) => self.zxsec_bench(&request),
            (_, ["configs", ..]) => self.configs(request, &method, &path[1..]).await,
            (_, ["proxies", rest @ ..]) => self.proxies(request, &method, rest).await,
            (&Method::GET, ["group", rest @ ..]) => self.groups(request, rest).await,
            (&Method::GET, ["rules"]) => self.rules(),
            (&Method::PATCH, ["rules", "disable"]) => self.disable_rules(request).await,
            (_, ["connections", rest @ ..]) => self.connections(request, &method, rest).await,
            (_, ["providers", "proxies", rest @ ..]) => {
                self.proxy_providers(request, &method, rest).await
            }
            (_, ["providers", "rules", rest @ ..]) => self.rule_providers(&method, rest).await,
            (&Method::POST, ["cache", "fakeip", "flush"]) => {
                match self.control.dns_flush_fake_ip(Empty {}).await {
                    Ok(_) => empty(StatusCode::NO_CONTENT),
                    Err(err) => error(StatusCode::BAD_REQUEST, &err.message),
                }
            }
            (&Method::POST, ["cache", "dns", "flush"]) => {
                let _ = self.control.dns_clear_cache(Empty {}).await;
                empty(StatusCode::NO_CONTENT)
            }
            (&Method::GET, ["dns", "query"]) => self.dns_query(&request).await,
            (&Method::GET, ["ui", rest @ ..]) => self.ui(rest).await,
            (_, ["restart" | "upgrade" | "debug" | "storage" | "ui", ..]) => unsupported(),
            (
                _,
                []
                | ["version" | "traffic" | "memory" | "logs" | "rules" | "group" | "zxsec"]
                | ["zxsec", "reset"]
                | ["group", _]
                | ["group", _, "delay"]
                | ["rules", "disable"]
                | ["cache", "fakeip" | "dns", "flush"]
                | ["dns", "query"],
            ) => method_not_allowed(),
            _ => not_found_text(),
        }
    }

    async fn logs(&self, request: Request<Incoming>) -> Response<Body> {
        let level = query(request.uri(), "level").unwrap_or_else(|| "info".to_string());
        let Some(level) = shapes::parse_level(&level) else {
            return bad_request();
        };
        let structured = query(request.uri(), "format").as_deref() == Some("structured");
        let values = stream::logs(&self.control, level, structured).await;
        stream::respond(request, values, &self.sessions)
    }

    /// Clash-compatible SEC telemetry consumed by Prism SB's SEC dashboard.
    fn zxsec(&self) -> Response<Body> {
        json(&zxsec_payload())
    }

    /// Reset process-local SEC counters without touching active sessions.
    fn zxsec_reset(&self) -> Response<Body> {
        concord_zxsec::reset_telemetry();
        json(&json!({ "ok": true, "reset": true }))
    }

    /// `GET /zxsec/bench?len=15000&batch=8&iters=200&mode=1`
    ///
    /// Synthetic records straight onto the device, so the panel can show what
    /// one ioctl costs at each record size instead of guessing from a live run.
    fn zxsec_bench(&self, request: &Request<Incoming>) -> Response<Body> {
        let len = query(request.uri(), "len")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(15000);
        let batch = query(request.uri(), "batch")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1);
        let iters = query(request.uri(), "iters")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(200);
        let mode = query(request.uri(), "mode")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        if !(32..=65280).contains(&len) || iters == 0 || iters > 100_000 || mode > 2 {
            return bad_request();
        }

        match concord_zxsec::bench(len, batch, iters, mode) {
            Ok(r) => json(&json!({
                "ok": true,
                "len": len,
                "mode": mode,
                "batch": r.batch,
                "iters": iters,
                "ops": r.ops,
                "ns": r.ns,
                "ns_per_op": r.ns_per_op(),
                "us_per_op": r.ns_per_op() / 1000.0,
                "mb_per_s": r.mb_per_s(len),
            })),
            Err(rc) => json(&json!({
                "ok": false,
                "errno": -rc,
                "error": std::io::Error::from_raw_os_error(-rc).to_string(),
            })),
        }
    }

    /// `external-ui`: the bundle mihomo serves at `/ui`, read from the directory beside the
    /// profile. A name the bundle does not hold falls back to `index.html`, because every
    /// dashboard routes on the client; a name that climbs out of the directory never lands.
    async fn ui(&self, rest: &[&str]) -> Response<Body> {
        let Some(root) = ui_root() else {
            return not_found();
        };
        if rest
            .iter()
            .any(|part| *part == ".." || part.contains('\\') || part.contains('/'))
        {
            return not_found();
        }
        let mut wanted = root.clone();
        for part in rest {
            wanted.push(*part);
        }
        if wanted.is_dir() {
            wanted.push("index.html");
        }
        let (path, body) = match tokio::fs::read(&wanted).await {
            Ok(body) => (wanted, body),
            Err(_) => {
                let index = root.join("index.html");
                match tokio::fs::read(&index).await {
                    Ok(body) => (index, body),
                    Err(_) => return not_found(),
                }
            }
        };
        file(body, mime_of(&path))
    }

    async fn catalog(&self) -> Option<Catalog> {
        let groups = self.control.proxy_groups(Empty {}).await.ok()?;
        let states = self
            .control
            .proxy_states(ProxyStatesParams::default())
            .await
            .map(|states| states.proxies)
            .unwrap_or_default();
        Some(Catalog::new(groups, states))
    }

    async fn proxies(
        &self,
        request: Request<Incoming>,
        method: &Method,
        rest: &[&str],
    ) -> Response<Body> {
        let Some(catalog) = self.catalog().await else {
            return not_found();
        };
        match (method, rest) {
            (&Method::GET, []) => json(&catalog.all()),
            (_, [name, tail @ ..]) => {
                let Some(proxy) = catalog.get(name) else {
                    return not_found();
                };
                match (method, tail) {
                    (&Method::GET, []) => json(&proxy),
                    (&Method::PUT, []) => self.select(request, &catalog, name).await,
                    (&Method::DELETE, []) => self.unfix(&catalog, name).await,
                    (&Method::GET, ["delay"]) => {
                        self.delay(&request, DelayTarget::Direct, name).await
                    }
                    _ => method_not_allowed(),
                }
            }
            _ => method_not_allowed(),
        }
    }

    async fn select(
        &self,
        request: Request<Incoming>,
        catalog: &Catalog,
        group: &str,
    ) -> Response<Body> {
        let Some(body): Option<Value> = read_json(request).await else {
            return bad_request();
        };
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return bad_request();
        };
        let selectable = catalog
            .group(group)
            .is_some_and(|info| info.kind == "Selector" || info.fixed.is_some());
        if !selectable {
            return error(StatusCode::BAD_REQUEST, "Must be a Selector");
        }
        let params = ProxySelectParams {
            group: group.to_string(),
            proxy: name.to_string(),
        };
        match self
            .control
            .proxy_select_as(Origin::Controller, params)
            .await
        {
            Ok(_) => empty(StatusCode::NO_CONTENT),
            Err(err) if matches!(err.data, ErrorData::NotFound { .. }) => error(
                StatusCode::BAD_REQUEST,
                "Selector update error: proxy not exist",
            ),
            Err(err) => error(
                StatusCode::BAD_REQUEST,
                &format!("Selector update error: {}", err.message),
            ),
        }
    }

    /// `proxies.go:150-160`: only a group that can be fixed, not a selector.
    async fn unfix(&self, catalog: &Catalog, group: &str) -> Response<Body> {
        if !catalog
            .group(group)
            .is_some_and(|info| info.fixed.is_some())
        {
            return bad_request();
        }
        match self.clear_fixed(group).await {
            Ok(()) => empty(StatusCode::NO_CONTENT),
            Err(_) => bad_request(),
        }
    }

    async fn clear_fixed(&self, group: &str) -> Result<(), ApiError> {
        let params = ProxySelectParams {
            group: group.to_string(),
            proxy: String::new(),
        };
        self.control
            .proxy_select_as(Origin::Controller, params)
            .await
            .map(|_| ())
    }

    /// `proxies.go:106-148`: a bad `timeout` or `expected` is 400, a deadline
    /// already past is 504, any other failure 503.
    async fn delay(
        &self,
        request: &Request<Incoming>,
        target: DelayTarget,
        name: &str,
    ) -> Response<Body> {
        let Some(timeout) = query(request.uri(), "timeout").and_then(|t| t.parse::<i16>().ok())
        else {
            return bad_request();
        };
        let Some(expected) = statuses(request) else {
            return bad_request();
        };
        let Ok(timeout) = u64::try_from(timeout) else {
            return error(StatusCode::GATEWAY_TIMEOUT, "Timeout");
        };
        if timeout == 0 {
            return error(StatusCode::GATEWAY_TIMEOUT, "Timeout");
        }
        let url = query(request.uri(), "url");
        let result = self
            .control
            .delay_test_of(target, name, url, expected, timeout)
            .await;
        match result.value {
            delay if delay > 0 => json(&json!({ "delay": delay })),
            -1 => error(StatusCode::GATEWAY_TIMEOUT, "Timeout"),
            _ => error(
                StatusCode::SERVICE_UNAVAILABLE,
                "An error occurred in the delay test",
            ),
        }
    }

    async fn groups(&self, request: Request<Incoming>, rest: &[&str]) -> Response<Body> {
        let Some(catalog) = self.catalog().await else {
            return not_found();
        };
        let [name, tail @ ..] = rest else {
            return json(&catalog.groups_only());
        };
        let Some(info) = catalog.group(name) else {
            return not_found();
        };
        match tail {
            [] => json(&shapes::group(info, catalog.states.get(*name))),
            ["delay"] => {
                if info.fixed.is_some() {
                    let _ = self.clear_fixed(name).await;
                }
                let targets = self.control.group_targets(name);
                self.group_delay(&request, targets).await
            }
            _ => not_found_text(),
        }
    }

    /// `groupbase.go:237-263`: the members that answered, or 504 when none did.
    async fn group_delay(
        &self,
        request: &Request<Incoming>,
        targets: Vec<(String, DelayTarget)>,
    ) -> Response<Body> {
        let Some(timeout) = query(request.uri(), "timeout").and_then(|t| t.parse::<i32>().ok())
        else {
            return bad_request();
        };
        let Some(expected) = statuses(request) else {
            return bad_request();
        };
        let timeout = match u64::try_from(timeout) {
            Ok(timeout) if timeout > 0 => timeout,
            _ => return error(StatusCode::GATEWAY_TIMEOUT, ALL_TIMED_OUT),
        };
        let url = query(request.uri(), "url");
        let mut events = self.control.delay_run_of(
            targets,
            url,
            expected,
            timeout,
            Some(GROUP_DELAY_CONCURRENCY),
        );
        let mut delays: HashMap<String, i32> = HashMap::new();
        while let Some(Delivery::Event { data, .. }) = events.next().await {
            match data {
                DelayRunEvent::Result { name, value, .. } if value > 0 => {
                    delays.insert(name, value);
                }
                DelayRunEvent::Result { .. } => {}
                DelayRunEvent::Done => break,
            }
        }
        if delays.is_empty() {
            return error(StatusCode::GATEWAY_TIMEOUT, ALL_TIMED_OUT);
        }
        json(&delays)
    }

    fn rules(&self) -> Response<Body> {
        json(&shapes::rules(&self.control.rule_views()))
    }

    /// `hub/route/rules.go:75-99`: `{ "<index>": true/false }`, ignoring negative or
    /// out-of-range indices and resetting on config reload or restart.
    async fn disable_rules(&self, request: Request<Incoming>) -> Response<Body> {
        let Some(updates) = read_json(request).await.and_then(shapes::rule_disables) else {
            return bad_request();
        };
        if !updates.is_empty() {
            self.control.rule_disable(&updates);
        }
        empty(StatusCode::NO_CONTENT)
    }

    async fn connections(
        &self,
        request: Request<Incoming>,
        method: &Method,
        rest: &[&str],
    ) -> Response<Body> {
        match (method, rest) {
            (&Method::GET, []) if crate::http::is_websocket(request.headers()) => {
                let period = match query(request.uri(), "interval") {
                    None => DEFAULT_CONNECTIONS_INTERVAL_MS,
                    Some(text) => match text.parse::<u64>() {
                        Ok(millis) if millis > 0 => millis,
                        _ => return bad_request(),
                    },
                };
                let values =
                    stream::connections(self.control.clone(), Duration::from_millis(period));
                stream::respond(request, values, &self.sessions)
            }
            (&Method::GET, []) => json(&stream::connection_snapshot(&self.control).await),
            (&Method::DELETE, []) => {
                let params = ConnectionCloseParams {
                    ids: None,
                    all: true,
                };
                let _ = self.control.connection_close(params).await;
                empty(StatusCode::NO_CONTENT)
            }
            (&Method::DELETE, [id]) => {
                if let Ok(id) = id.parse::<u64>() {
                    let params = ConnectionCloseParams {
                        ids: Some(vec![id]),
                        all: false,
                    };
                    let _ = self.control.connection_close(params).await;
                }
                empty(StatusCode::NO_CONTENT)
            }
            _ => method_not_allowed(),
        }
    }

    async fn proxy_providers(
        &self,
        request: Request<Incoming>,
        method: &Method,
        rest: &[&str],
    ) -> Response<Body> {
        if let ["default", tail @ ..] = rest {
            return match (method, tail) {
                (&Method::PUT, []) | (&Method::GET, ["healthcheck"]) => {
                    empty(StatusCode::NO_CONTENT)
                }
                (&Method::GET, tail) => {
                    let Some(catalog) = self.catalog().await else {
                        return not_found();
                    };
                    let [proxy, rest @ ..] = tail else {
                        return json(&catalog.default_provider());
                    };
                    let Some(member) = catalog.default_member(proxy) else {
                        return not_found();
                    };
                    match rest {
                        [] => json(&catalog.shape(member)),
                        ["healthcheck"] => self.delay(&request, DelayTarget::Direct, proxy).await,
                        _ => not_found_text(),
                    }
                }
                _ => method_not_allowed(),
            };
        }
        let providers: Vec<_> = self
            .control
            .provider_list(Empty {})
            .await
            .map(|list| list.providers)
            .unwrap_or_default()
            .into_iter()
            .filter(|info| info.kind == ProviderKind::Proxy)
            .collect();
        let [name, tail @ ..] = rest else {
            if method != Method::GET {
                return method_not_allowed();
            }
            let Some(catalog) = self.catalog().await else {
                return not_found();
            };
            let mut map = Map::new();
            for info in &providers {
                let members = self.control.provider_members(&info.name);
                map.insert(info.name.clone(), shapes::proxy_provider(info, &members));
            }
            map.insert("default".to_string(), catalog.default_provider());
            return json(&json!({ "providers": map }));
        };
        let Some(info) = providers.iter().find(|info| info.name == *name) else {
            return not_found();
        };
        match (method, tail) {
            (&Method::GET, []) => json(&shapes::proxy_provider(
                info,
                &self.control.provider_members(name),
            )),
            (&Method::PUT, []) => match self.control.proxy_provider_update(name).await {
                Ok(()) => empty(StatusCode::NO_CONTENT),
                Err(err) => error(StatusCode::SERVICE_UNAVAILABLE, &err.message),
            },
            (&Method::GET, ["healthcheck"]) => {
                let name = name.to_string();
                let params = ProviderNameParams { name };
                let _ = self.control.provider_health_check(params).await;
                empty(StatusCode::NO_CONTENT)
            }
            (&Method::GET, [proxy, rest @ ..]) => match rest {
                [] => match self.control.provider_member(name, proxy) {
                    Some((member, state)) => json(&shapes::node(&member, Some(&state))),
                    None => not_found(),
                },
                ["healthcheck"] => match self.control.provider_target(name, proxy) {
                    Some(target) => self.delay(&request, target, proxy).await,
                    None => not_found(),
                },
                _ => not_found_text(),
            },
            _ => method_not_allowed(),
        }
    }

    async fn rule_providers(&self, method: &Method, rest: &[&str]) -> Response<Body> {
        match (method, rest) {
            (&Method::GET, []) => {
                let list = self.control.provider_list(Empty {}).await;
                let providers = list.map(|list| list.providers).unwrap_or_default();
                let map: Map<String, Value> = providers
                    .iter()
                    .filter(|info| info.kind == ProviderKind::Rule)
                    .map(|info| (info.name.clone(), shapes::rule_provider(info)))
                    .collect();
                json(&json!({ "providers": map }))
            }
            (&Method::PUT, [name]) => match self.control.rule_provider_update(name).await {
                Ok(()) => empty(StatusCode::NO_CONTENT),
                Err(err) if matches!(err.data, ErrorData::NotFound { .. }) => not_found(),
                Err(err) => error(StatusCode::SERVICE_UNAVAILABLE, &err.message),
            },
            _ => method_not_allowed(),
        }
    }

    async fn dns_query(&self, request: &Request<Incoming>) -> Response<Body> {
        let params = DnsQueryParams {
            name: query(request.uri(), "name").unwrap_or_default(),
            qtype: Some(query(request.uri(), "type").unwrap_or_else(|| "A".to_string())),
        };
        match self.control.dns_query(params).await {
            Ok(result) => json(&shapes::dns(&result)),
            Err(err) if matches!(err.data, ErrorData::InvalidParams { .. }) => {
                error(StatusCode::BAD_REQUEST, "invalid query type")
            }
            Err(err) => error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
        }
    }

    async fn configs(
        &self,
        request: Request<Incoming>,
        method: &Method,
        rest: &[&str],
    ) -> Response<Body> {
        match (method, rest) {
            (&Method::GET, []) => match self.control.config_general(Empty {}).await {
                Ok(state) => json(&shapes::configs(&state)),
                Err(err) => error(StatusCode::SERVICE_UNAVAILABLE, &err.message),
            },
            (&Method::PATCH, []) => self.patch(request).await,
            (&Method::PUT, []) => self.reload(request).await,
            (&Method::POST, ["geo"]) => self.update_geo().await,
            _ => method_not_allowed(),
        }
    }

    async fn patch(&self, request: Request<Incoming>) -> Response<Body> {
        let Some(Object(patch)): Option<Object<Patch>> = read_json(request).await else {
            return bad_request();
        };
        let update = match patch.into_update(self.control.host_owned()) {
            Ok(update) => update,
            Err(keys) => {
                return error(
                    StatusCode::BAD_REQUEST,
                    &format!("cannot be changed by Concord: {}", keys.join(", ")),
                );
            }
        };
        match self
            .control
            .config_update_as(Origin::Controller, update)
            .await
        {
            Ok(_) => empty(StatusCode::NO_CONTENT),
            Err(err) => error(StatusCode::BAD_REQUEST, &err.message),
        }
    }

    /// `configs.go:405-454`. A host owns the profile, so only a core running on
    /// its own reloads one; mihomo's embedded builds refuse this the same way.
    async fn reload(&self, request: Request<Incoming>) -> Response<Body> {
        if self.control.host_owned() {
            return error(
                StatusCode::METHOD_NOT_ALLOWED,
                "the host owns the profile; reload it there",
            );
        }
        let Some(source): Option<Option<Object<ConfigSource>>> = read_json(request).await else {
            return bad_request();
        };
        let ConfigSource { path, payload } =
            source.map(|Object(source)| source).unwrap_or_default();
        let text = |value: String| (!value.is_empty()).then_some(value);
        let reload = match (text(payload), text(path)) {
            (Some(payload), _) => Reload::Text(payload),
            (None, Some(path)) => Reload::Path(path),
            (None, None) => Reload::Started,
        };
        match self
            .control
            .reload_profile_as(Origin::Controller, reload)
            .await
        {
            Ok(_) => empty(StatusCode::NO_CONTENT),
            Err(err) => error(StatusCode::BAD_REQUEST, &err.message),
        }
    }

    /// mihomo updates every database before it answers; `geo.update` starts one
    /// kind at a time and reports each on `events.watch`. A kind already
    /// updating is waited for, not refused.
    async fn update_geo(&self) -> Response<Body> {
        let watch = EventsWatchParams::default();
        let Ok(subscription) = self.control.events_watch(watch).await else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "events unavailable");
        };
        let mut events = subscription.events;
        let mut pending = Vec::new();
        for (index, kind) in GEO_KINDS.into_iter().enumerate() {
            let params = GeoUpdateParams {
                kind: kind.to_string(),
            };
            match self.control.geo_update(params).await {
                Ok(_) => pending.push(kind),
                Err(err) if matches!(err.data, ErrorData::Conflict { .. }) => pending.push(kind),
                Err(err) => {
                    let mut message = format!("{kind}: {}", err.message);
                    if !pending.is_empty() {
                        message.push_str(&format!("; {} still updating", pending.join(", ")));
                    }
                    let skipped = &GEO_KINDS[index + 1..];
                    if !skipped.is_empty() {
                        message.push_str(&format!("; {} not started", skipped.join(", ")));
                    }
                    return error(StatusCode::INTERNAL_SERVER_ERROR, &message);
                }
            }
        }
        let mut failure = None;
        while !pending.is_empty() {
            let Some(delivery) = events.next().await else {
                let message = format!("no outcome for {}: events ended", pending.join(", "));
                return error(StatusCode::INTERNAL_SERVER_ERROR, &message);
            };
            let Delivery::Event {
                data:
                    CoreEvent::ResourceUpdate {
                        kind: ResourceKind::Geo,
                        name,
                        phase,
                        error,
                    },
                ..
            } = delivery
            else {
                continue;
            };
            if phase == ResourcePhase::Updating {
                continue;
            }
            pending.retain(|kind| *kind != name);
            if phase == ResourcePhase::Failed {
                failure = Some(error);
            }
        }
        match failure {
            Some(message) => error(StatusCode::INTERNAL_SERVER_ERROR, &message),
            None => empty(StatusCode::NO_CONTENT),
        }
    }
}

const GEO_KINDS: [&str; 3] = ["MMDB", "ASN", "GEOSITE"];
/// `groupbase.go:259`.
const ALL_TIMED_OUT: &str = "get delay: all proxies timeout";
const GROUP_DELAY_CONCURRENCY: u32 = 10;

/// Where `external-ui` points. mihomo reads the relative name off the directory it was started
/// with, so the shell resolves it and hands the absolute path in; without that word the working
fn zxsec_stats_text() -> String {
    std::fs::read_to_string("/sys/kernel/debug/zx279133-ipsec/stats").unwrap_or_default()
}

fn zxsec_line<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim() == key {
            Some(v.trim())
        } else {
            None
        }
    })
}

fn zxsec_leading_number(s: &str) -> Option<u64> {
    let s = s.trim_start();
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if end == 0 {
        None
    } else {
        s[..end].parse().ok()
    }
}

fn zxsec_kv_number(text: &str, key: &str, marker: &str) -> u64 {
    zxsec_line(text, key)
        .and_then(|line| line.split(marker).nth(1))
        .and_then(zxsec_leading_number)
        .unwrap_or(0)
}

fn zxsec_max_sessions(text: &str) -> u64 {
    zxsec_line(text, "pd1_dev_sec")
        .and_then(|line| line.split("active_sess=").nth(1))
        .and_then(|rest| rest.split('/').nth(1))
        .and_then(zxsec_leading_number)
        .unwrap_or(0)
}

fn zxsec_dir(ops: u64, bytes: u64, ioctl_fallbacks: u64, short_ops: u64) -> Value {
    json!({
        "hw_ops": ops,
        "hw_bytes": bytes,
        "sw_ops": short_ops,
        "sw_bytes": 0,
        "sw_fallback_short": short_ops,
        "sw_fallback_oversize": 0,
        "sw_fallback_slot_busy": 0,
        "sw_fallback_closed": 0,
        "sw_fallback_ioctl_err": ioctl_fallbacks,
    })
}

/// Build the JSON shape used by `common/zxsec/zxsec_api.go` in sing-box.
/// Counters Concord does not track are reported as zero rather than omitted,
/// so the dashboard can render both cores with one view.
fn zxsec_payload() -> Value {
    let stats = zxsec_stats_text();
    let t = concord_zxsec::telemetry();
    let disabled_by_env = std::env::var("CONCORD_ZXSEC").as_deref() == Ok("0");
    let enabled = concord_zxsec::available() && !disabled_by_env;
    let queue_mode = stats
        .split("sec_q=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .unwrap_or("PD0-mux")
        .to_string();
    let arena_kib = zxsec_kv_number(&stats, "coal_pkts/ticks", "arena_kb=");
    let slots = zxsec_line(&stats, "pd0_slots_free")
        .and_then(zxsec_leading_number)
        .unwrap_or(0);
    let max_sessions = zxsec_max_sessions(&stats);

    let batch = concord_zxsec::batch_stats();
    let ktls = concord_tls::ktls_counters();
    let dataplane = json!({
        "aes_gcm": {
            "tx": zxsec_dir(t.aes128_tx_ops + t.aes256_tx_ops,
                            t.aes128_tx_bytes + t.aes256_tx_bytes, 0,
                            t.short_tx_ops),
            "rx": zxsec_dir(t.aes128_rx_ops + t.aes256_rx_ops,
                            t.aes128_rx_bytes + t.aes256_rx_bytes,
                            t.open_ioctl_fallbacks, t.short_rx_ops),
        },
        "aes_ccm": { "tx": zxsec_dir(0, 0, 0, 0), "rx": zxsec_dir(0, 0, 0, 0) },
        "aes_ctr": { "tx": zxsec_dir(0, 0, 0, 0), "rx": zxsec_dir(0, 0, 0, 0) },
        "aes_cbc": { "tx": zxsec_dir(0, 0, 0, 0), "rx": zxsec_dir(0, 0, 0, 0) },
        "aes_ecb": { "tx": zxsec_dir(0, 0, 0, 0), "rx": zxsec_dir(0, 0, 0, 0) },
        "sm4":     { "tx": zxsec_dir(0, 0, 0, 0), "rx": zxsec_dir(0, 0, 0, 0) },
        "hmac":    { "tx": zxsec_dir(0, 0, 0, 0), "rx": zxsec_dir(0, 0, 0, 0) },
        "batch": {
            "submits": batch.submits(),
            "total_ops": batch.ops(),
            "coalesced_batches": batch.coalesced_batches,
            "coalesced_ops": batch.coalesced_ops,
            "max_batch_size": batch.max_batch,
        },
    });

    let capability = concord_tls::tls13_device_support();

    json!({
        "enabled": enabled,
        "disabled_by_env": disabled_by_env,
        "ktls_available": stats.contains("kTLS SG ZC"),
        "tls": {
            // Whether this process offers its sockets to the kernel, and what the kernel
            // did with them. `records` is `/proc/net/tls_stat`, so it counts the whole
            // box, not this process: anything else speaking TLS shows up here too.
            "ktls_enabled": concord_tls::ktls_enabled(),
            "own_hello": concord_tls::tls13_own_hello(),
            // Empty means the browser preset's order is in use.
            "cipher_order": concord_tls::tls13_cipher_order(),
            // "preset" | "auto" | "custom", and whether the hello offers AES-GCM alone.
            "cipher_source": concord_tls::tls13_cipher_source(),
            "aes_only": concord_tls::tls13_aes_only(),
            // What `auto` decided from, so a surprising order can be explained.
            "capability": {
                "cpu_aes": capability.cpu_aes,
                "hw_aes_gcm": capability.hw_aes_gcm,
                "ktls": capability.ktls,
            },
            "kernel_connections": ktls.connections,
            "records": { "tx": ktls.tx_sw + ktls.tx_device, "rx": ktls.rx_sw + ktls.rx_device },
            "decrypt_errors": ktls.decrypt_error,
        },
        "aes_priority_preferred": std::env::var("CONCORD_TLS13_CHACHA").as_deref() != Ok("1"),
        "device": {
            "path": "/dev/zx279133-sec",
            "abi_version": 1,
            "queue_mode": queue_mode,
            "queue_id": 0,
            "slots": slots,
            "slot_kib": 64,
            "arena_kib": arena_kib,
            "max_sessions": max_sessions,
            "min_hw_bytes": 64,
            "algorithms": ["aes_gcm", "aes_ccm", "aes_ctr", "aes_cbc", "sm4", "hmac"],
            "alg_mask": "0x1ffffe",
        },
        "sessions": {
            "active_sessions": t.sessions_active,
            "total_allocated": t.sessions_total_allocated,
            "total_released": t.sessions_total_released,
            "enospc_fallbacks": t.sessions_enospc_fallbacks,
            "alloc_aes_gcm": t.sessions_alloc_aes_gcm,
            "alloc_aes_ccm": 0,
            "alloc_aes_ctr": 0,
            "alloc_aes_cbc": 0,
            "alloc_hmac": 0,
        },
        "dataplane": dataplane,
        "quic": {
            "active_hw_aeads": 0,
            "allocated_hw_aeads": 0,
            "released_hw_aeads": 0,
            "aes128_key_directions": 0,
            "aes256_key_directions": 0,
            "chacha_key_directions": 0,
            "sec_aead_open_packets": 0,
            "sec_aead_seal_packets": 0,
            "sec_aead_open_bytes": 0,
            "sec_aead_seal_bytes": 0,
            "key_updates": 0,
            "stream_borrow_readers": 0,
        },
    })
}

/// directory's `ui` answers, which is what a bare `external-ui: ui` means.
fn ui_root() -> Option<PathBuf> {
    match std::env::var_os("CONCORD_UI_DIR") {
        Some(dir) if !dir.is_empty() => Some(PathBuf::from(dir)),
        _ => std::env::current_dir()
            .ok()
            .map(|dir| dir.join("ui"))
            .filter(|dir| dir.is_dir()),
    }
}

/// The type a dashboard file is served as, by extension: bundles name their assets by hash, so
/// the suffix is the only hint there is.
fn mime_of(path: &Path) -> &'static str {
    match path.extension().and_then(|ext| ext.to_str()).unwrap_or_default() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn method_not_allowed() -> Response<Body> {
    empty(StatusCode::METHOD_NOT_ALLOWED)
}

/// chi's plain answer for a path it has no route for.
fn not_found_text() -> Response<Body> {
    let mut response = Response::new(crate::http::full("404 page not found\n"));
    *response.status_mut() = StatusCode::NOT_FOUND;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

async fn read_json<T: serde::de::DeserializeOwned>(request: Request<Incoming>) -> Option<T> {
    let body = request.into_body();
    if body.size_hint().lower() > MAX_MESSAGE {
        return None;
    }
    let limit = usize::try_from(MAX_MESSAGE).unwrap_or(usize::MAX);
    let read = Limited::new(body, limit).collect();
    let bytes = timeout(CLIENT_TIMEOUT, read).await.ok()?.ok()?.to_bytes();
    serde_json::from_slice(&bytes).ok()
}
