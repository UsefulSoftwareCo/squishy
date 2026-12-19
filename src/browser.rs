use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
    sync::{Mutex, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, broadcast, mpsc, oneshot},
    time::timeout,
};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

use crate::sync::{
    CookieDelete, CookieKey, PartitionKey, Source, StoreEvent, SyncStore, SyncedCookie,
    bad_request, domain_scoped, http_err, normalize_origin, now_ms, site_key, site_key_for_host,
    valid_http_url,
};

const SYNTHETIC_HTML_B64: &str = "PCFET0NUWVBFIGh0bWw+PGh0bWw+PGhlYWQ+PG1ldGEgY2hhcnNldD0idXRmLTgiPjwvaGVhZD48Ym9keT48L2JvZHk+PC9odG1sPg==";

const HYDRATE_SCRIPT_TEMPLATE: &str = r#"
(async function(lsData, idbData, opfsData) {
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function decode(val) {
    if (val === null || typeof val !== 'object') return val;
    if (Array.isArray(val)) {
      const out = new Array(val.length);
      for (let i = 0; i < val.length; i++) out[i] = await decode(val[i]);
      return out;
    }
    const t = val.__sq_t;
    if (t) {
      switch (t) {
        case 'undef': return undefined;
        case 'num':
          if (val.v === 'NaN') return NaN;
          if (val.v === 'Inf') return Infinity;
          if (val.v === '-Inf') return -Infinity;
          if (val.v === '-0') return -0;
          return Number(val.v);
        case 'bigint': return BigInt(val.v);
        case 'date': return new Date(val.v);
        case 'regexp': return new RegExp(val.source, val.flags);
        case 'url': return new URL(val.v);
        case 'ab': return b64ToBytes(val.v).buffer;
        case 'ta': {
          const bytes = b64ToBytes(val.v);
          const Ctor = globalThis[val.ctor] || Uint8Array;
          return new Ctor(bytes.buffer, 0, Math.floor(bytes.byteLength / (Ctor.BYTES_PER_ELEMENT || 1)));
        }
        case 'dv': return new DataView(b64ToBytes(val.v).buffer);
        case 'blob': return new Blob([b64ToBytes(val.v)], { type: val.mime || '' });
        case 'file': return new File([b64ToBytes(val.v)], val.name || 'file', {
          type: val.mime || '',
          lastModified: val.lastModified || Date.now()
        });
        case 'map': {
          const m = new Map();
          for (const [k, v] of (val.v || [])) m.set(await decode(k), await decode(v));
          return m;
        }
        case 'set': {
          const s = new Set();
          for (const item of (val.v || [])) s.add(await decode(item));
          return s;
        }
        case 'cryptokey': {
          try {
            return await crypto.subtle.importKey(
              'jwk',
              val.jwk,
              val.algorithm,
              Boolean(val.extractable),
              val.usages || []
            );
          } catch (_) {
            return null;
          }
        }
        case 'unserializable':
          return undefined;
      }
    }
    const obj = {};
    for (const [k, v] of Object.entries(val)) {
      obj[k] = await decode(v);
    }
    return obj;
  }

  const report = { ok: true, localStorageKeys: 0, indexedDbDbs: 0, indexedDbRecords: 0, opfsFiles: 0, errors: [] };

  if (lsData && typeof lsData === 'object') {
    try {
      window.localStorage.clear();
      for (const [k, v] of Object.entries(lsData)) {
        window.localStorage.setItem(k, String(v));
        report.localStorageKeys++;
      }
    } catch (e) {
      report.errors.push('localStorage: ' + (e && e.message ? e.message : String(e)));
    }
  }

  if (Array.isArray(idbData) && idbData.length > 0 && typeof indexedDB !== 'undefined') {
    const openAndPopulate = async (dbSpec) => {
      const name = dbSpec.name;
      const version = Math.max(1, Number(dbSpec.version) || 1);
      const stores = Array.isArray(dbSpec.stores) ? dbSpec.stores : [];

      await new Promise((resolve) => {
        const del = indexedDB.deleteDatabase(name);
        del.onsuccess = () => resolve();
        del.onerror = () => resolve();
        del.onblocked = () => resolve();
      });

      const db = await new Promise((resolve, reject) => {
        const req = indexedDB.open(name, version);
        req.onupgradeneeded = () => {
          const d = req.result;
          for (const st of stores) {
            const opts = {};
            if (st.keyPath !== null && st.keyPath !== undefined) opts.keyPath = st.keyPath;
            if (st.autoIncrement) opts.autoIncrement = true;
            const os = d.objectStoreNames.contains(st.name)
              ? req.transaction.objectStore(st.name)
              : d.createObjectStore(st.name, opts);
            for (const idx of (st.indexes || [])) {
              if (!os.indexNames.contains(idx.name)) {
                try {
                  os.createIndex(idx.name, idx.keyPath, {
                    unique: Boolean(idx.unique),
                    multiEntry: Boolean(idx.multiEntry),
                  });
                } catch (_) {}
              }
            }
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error || new Error('Failed to open IDB ' + name));
      });

      try {
        const storeNames = stores.map((s) => s.name).filter((n) => db.objectStoreNames.contains(n));
        if (storeNames.length > 0) {
          const decodedStores = [];
          for (const st of stores) {
            if (!db.objectStoreNames.contains(st.name)) continue;
            const records = [];
            for (const rec of (st.records || [])) {
              const value = await decode(rec.value);
              const key = rec.key !== undefined ? await decode(rec.key) : undefined;
              records.push({ key, value });
            }
            decodedStores.push({ name: st.name, hasKeyPath: st.keyPath !== null && st.keyPath !== undefined, records });
          }

          await new Promise((resolve, reject) => {
            const tx = db.transaction(storeNames, 'readwrite');
            for (const st of decodedStores) {
              const os = tx.objectStore(st.name);
              for (const rec of st.records) {
                try {
                  if (st.hasKeyPath) {
                    os.put(rec.value);
                  } else {
                    os.put(rec.value, rec.key);
                  }
                  report.indexedDbRecords++;
                } catch (e) {
                  report.errors.push(name + '/' + st.name + ': ' + (e && e.message ? e.message : String(e)));
                }
              }
            }
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error || new Error('IDB tx error'));
            tx.onabort = () => reject(tx.error || new Error('IDB tx aborted'));
          });
        }
        report.indexedDbDbs++;
      } finally {
        db.close();
      }
    };

    for (const dbSpec of idbData) {
      try {
        await openAndPopulate(dbSpec);
      } catch (e) {
        report.errors.push('idb ' + dbSpec.name + ': ' + (e && e.message ? e.message : String(e)));
      }
    }
  }

  if (Array.isArray(opfsData) && opfsData.length > 0 && navigator.storage && typeof navigator.storage.getDirectory === 'function') {
    try {
      const root = await navigator.storage.getDirectory();
      for (const item of opfsData) {
        if (!item || typeof item.path !== 'string') continue;
        try {
          let bytes = null;
          if (typeof item.data === 'string') {
            bytes = b64ToBytes(item.data);
          } else if (typeof item.fetchUrl === 'string') {
            const resp = await fetch(item.fetchUrl, { cache: 'no-store' });
            if (!resp.ok) throw new Error('HTTP ' + resp.status);
            bytes = new Uint8Array(await resp.arrayBuffer());
          }
          if (!bytes) continue;
          const parts = item.path.split('/').filter(Boolean);
          if (!parts.length) continue;
          let dir = root;
          for (let i = 0; i < parts.length - 1; i++) {
            dir = await dir.getDirectoryHandle(parts[i], { create: true });
          }
          const fh = await dir.getFileHandle(parts[parts.length - 1], { create: true });
          const writable = await fh.createWritable();
          await writable.write(bytes);
          await writable.close();
          report.opfsFiles++;
        } catch (e) {
          report.errors.push('opfs ' + item.path + ': ' + (e && e.message ? e.message : String(e)));
        }
      }
    } catch (e) {
      report.errors.push('opfs root: ' + (e && e.message ? e.message : String(e)));
    }
  }

  return report;
})
"#;

// Keep refs distinct across tabs and snapshots, including two snapshots of the same DOM.
static NEXT_REF: AtomicU64 = AtomicU64::new(1);
const SNAPSHOT_LIMIT: u64 = 120;
const SNAPSHOT_SCRIPT: &str = r#"
((first, limit) => {
  const refs = new Map();
  const interactiveSelector = 'a[href], button, input, textarea, select, [role="button"], [role="link"], [role="textbox"], [contenteditable="true"]';
  const els = [];
  const seen = new Set();
  for (const el of document.querySelectorAll(interactiveSelector)) {
    if (els.length >= limit) break;
    const rect = el.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) continue;
    const style = getComputedStyle(el);
    if (style.visibility === 'hidden' || style.display === 'none') continue;
    const label = (
      el.getAttribute('aria-label') ||
      Array.from(el.labels || [], label => label.innerText).join(' ').trim() ||
      el.innerText ||
      el.textContent ||
      el.getAttribute('placeholder') ||
      el.getAttribute('title') ||
      el.getAttribute('name') ||
      ''
    ).replace(/\s+/g, ' ').trim().slice(0, 100);
    const key = el.tagName + ':' + label + ':' + Math.round(rect.x) + ':' + Math.round(rect.y);
    if (seen.has(key)) continue;
    seen.add(key);
    const ref = '@e' + (first + els.length);
    refs.set(ref, el);
    els.push({
      ref,
      tag: el.tagName.toLowerCase(),
      role: el.getAttribute('role') || undefined,
      type: el.getAttribute('type') || undefined,
      name: label,
      href: el.getAttribute('href') || undefined,
      value: typeof el.value === 'string' ? el.value.slice(0, 100) : undefined,
      x: Math.round(rect.x + rect.width / 2),
      y: Math.round(rect.y + rect.height / 2),
    });
  }
  globalThis.snapshotRefs = refs;
  const text = (document.body ? document.body.innerText : '').replace(/\n{3,}/g, '\n\n').trim().slice(0, 8000);
  return {
    url: location.href,
    title: document.title,
    text,
    elements: els,
  };
})
"#;

#[derive(Clone, Debug)]
struct CdpEvent {
    session_id: Option<String>,
    method: String,
    params: Value,
}

struct CdpClient {
    tx: mpsc::UnboundedSender<String>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>,
    events: broadcast::Sender<CdpEvent>,
    next_id: AtomicU64,
    _reader: tokio::task::JoinHandle<()>,
    _writer: tokio::task::JoinHandle<()>,
}

impl CdpClient {
    async fn connect(ws_url: &str, protected: ProtectedSites, header_hints: bool) -> Result<Self> {
        let mut cfg = WebSocketConfig::default();
        cfg.max_message_size = None;
        cfg.max_frame_size = None;
        let (ws, _) = connect_async_with_config(ws_url, Some(cfg), false)
            .await
            .with_context(|| format!("Failed to connect CDP WebSocket at {ws_url}"))?;
        let (mut sink, mut stream) = ws.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        // Network events from every attached tab share this channel with DBSC and load waiters.
        let (events, _) = broadcast::channel(4096);

        let writer = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if sink.send(Message::Text(msg.into())).await.is_err() {
                    break;
                }
            }
        });

        let pending_reader = pending.clone();
        let events_reader = events.clone();
        let reader = tokio::spawn(async move {
            let mut requests = RequestUrls::new();
            while let Some(Ok(frame)) = stream.next().await {
                let text = match frame {
                    Message::Text(t) => t.to_string(),
                    Message::Close(_) => break,
                    _ => continue,
                };
                let Ok(val) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                if let Some(id) = val.get("id").and_then(Value::as_u64) {
                    if let Some(waiter) = pending_reader.lock().await.remove(&id) {
                        if let Some(err) = val.get("error") {
                            let msg = err
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("CDP error");
                            let _ = waiter.send(Err(anyhow!("CDP error: {msg}")));
                        } else {
                            let _ =
                                waiter.send(Ok(val.get("result").cloned().unwrap_or(Value::Null)));
                        }
                    }
                } else if let Some(method) = val.get("method").and_then(Value::as_str) {
                    let event = CdpEvent {
                        session_id: val
                            .get("sessionId")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        method: method.to_string(),
                        params: val.get("params").cloned().unwrap_or(Value::Null),
                    };
                    // Process DBSC before waking cookie readers. A lagging broadcast consumer
                    // could miss a registration or see it after sync-back already exported it.
                    for seen in observe_dbsc(&event, &mut requests, header_hints) {
                        if let Err(err) =
                            protected.protect(&seen.site, "dbsc", seen.status, seen.session_id)
                        {
                            eprintln!("[Executor Browse] could not protect {}: {err:#}", seen.site);
                        }
                    }
                    let _ = events_reader.send(event);
                }
            }
            let mut map = pending_reader.lock().await;
            for (_, waiter) in map.drain() {
                let _ = waiter.send(Err(anyhow!("CDP connection closed")));
            }
        });

        Ok(Self {
            tx,
            pending,
            events,
            next_id: AtomicU64::new(1),
            _reader: reader,
            _writer: writer,
        })
    }

    fn subscribe(&self) -> broadcast::Receiver<CdpEvent> {
        self.events.subscribe()
    }

    async fn send(&self, session_id: Option<&str>, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (done_tx, done_rx) = oneshot::channel();
        self.pending.lock().await.insert(id, done_tx);
        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("sessionId".to_string(), Value::String(sid.to_string()));
        }
        self.tx
            .send(payload.to_string())
            .map_err(|_| anyhow!("CDP socket closed"))?;
        match timeout(Duration::from_secs(30), done_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(anyhow!("CDP response channel dropped for {method}")),
            Err(_) => {
                self.pending.lock().await.remove(&id);
                Err(anyhow!("CDP call {method} timed out"))
            }
        }
    }
}

struct RunningBrowser {
    child: Child,
    cdp: Arc<CdpClient>,
    cookies_applied: usize,
    cookies_failed: usize,
    chrome_path: String,
    sessions: HashMap<String, String>, // targetId -> sessionId
    /// Cookies this Chromium and the vault last agreed on (see [`CookieBaseline`]).
    cookie_baseline: CookieBaseline,
}

/// One site's cookies at the last point this Chromium and the vault were reconciled (launch, a
/// live delta from another device, or a sync-back).
#[derive(Clone, Debug, Default, PartialEq)]
struct SiteBaseline {
    /// The vault's whole jar for the site.
    vault: SiteJar,
    /// Chromium's actual cookies after it normalized or rejected the vault's writes.
    browser: SiteJar,
}

/// A site's cookies by key.
type SiteJar = BTreeMap<CookieKey, SyncedCookie>;

/// Per-site baselines (see [`SiteBaseline`]) of one vault Chromium, by site key. Chromium's
/// changes to a site are what differs from `browser`. They are synced back only while the vault
/// still holds `vault` for that whole site. Otherwise another device changed the site meanwhile,
/// and its session wins as a whole, so the two are never merged cookie by cookie.
type CookieBaseline = BTreeMap<String, SiteBaseline>;

/// Groups cookies by site, dropping cookies the store would not keep.
fn by_site(cookies: impl IntoIterator<Item = SyncedCookie>) -> BTreeMap<String, SiteJar> {
    let mut sites: BTreeMap<String, SiteJar> = BTreeMap::new();
    for c in cookies.into_iter().filter_map(SyncedCookie::normalized) {
        if let Some(site) = site_key(&c.domain_bare()) {
            sites.entry(site).or_default().insert(c.key(), c);
        }
    }
    sites
}

/// Converts one CDP `Network.Cookie` into the vault's cookie shape.
fn cookie_from_cdp(item: &Value) -> Option<SyncedCookie> {
    let name = item.get("name").and_then(Value::as_str)?;
    let domain = item.get("domain").and_then(Value::as_str)?;
    let value = item.get("value").and_then(Value::as_str)?;
    let path = item.get("path").and_then(Value::as_str).unwrap_or("/");
    let secure = item.get("secure").and_then(Value::as_bool).unwrap_or(false);
    let http_only = item
        .get("httpOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let host_only = !domain.starts_with('.');
    let same_site = match item.get("sameSite").and_then(Value::as_str) {
        Some("None") => "no_restriction",
        Some("Lax") => "lax",
        Some("Strict") => "strict",
        _ => "unspecified",
    }
    .to_string();
    let expires = item.get("expires").and_then(Value::as_f64);
    let session = item
        .get("session")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || expires.is_none_or(|e| e <= 0.0);
    let partition_key = item.get("partitionKey").and_then(|pk| {
        pk.get("topLevelSite")
            .and_then(Value::as_str)
            .map(|top| PartitionKey {
                top_level_site: Some(top.to_string()),
                has_cross_site_ancestor: pk.get("hasCrossSiteAncestor").and_then(Value::as_bool),
            })
    });
    Some(SyncedCookie {
        name: name.to_string(),
        value: value.to_string(),
        domain: domain.to_string(),
        path: path.to_string(),
        secure,
        http_only,
        host_only,
        same_site,
        expiration_date: if session { None } else { expires },
        session,
        store_id: "0".to_string(),
        partition_key,
    })
}

/// Reads Chromium's whole cookie jar.
async fn read_cdp_cookies(cdp: &CdpClient) -> Result<Vec<SyncedCookie>> {
    let res = cdp.send(None, "Storage.getCookies", json!({})).await?;
    res.get("cookies")
        .and_then(Value::as_array)
        .context("Missing Chromium cookie list")?
        .iter()
        .map(|item| cookie_from_cdp(item).context("Incomplete Chromium cookie"))
        .collect()
}

#[derive(Debug, Default, PartialEq)]
struct SyncBackPlan {
    upserts: Vec<SyncedCookie>,
    deletes: Vec<CookieDelete>,
    /// Sites another device changed since the baseline. Chromium is reset to the vault for them.
    stale_sites: BTreeSet<String>,
    /// The baseline once `upserts` and `deletes` are committed. Stale sites keep their old entry
    /// until they are reset.
    baseline: CookieBaseline,
}

/// Decides what Chromium's jar changes in the vault, site by site (a three-way merge against the
/// baseline). A site syncs back only if the vault still holds the baseline jar for the whole site.
/// Then cookies Chromium changed or added are upserted, and baseline cookies it no longer holds are
/// deleted. Compare attributes against Chromium's own baseline so its expiry rounding and other
/// normalizations never look like edits.
///
/// `protected` sites keep a device-bound session in this Chromium. They are left out entirely: their
/// cookies are never exported, and the vault's copy never makes them stale, so they are never reset.
fn plan_sync_back(
    browser: Vec<SyncedCookie>,
    vault: &[SyncedCookie],
    baseline: &CookieBaseline,
    protected: &BTreeSet<String>,
) -> SyncBackPlan {
    let mut browser = by_site(browser);
    let mut vault = by_site(vault.iter().cloned());
    let sites: BTreeSet<String> = browser
        .keys()
        .chain(vault.keys())
        .chain(baseline.keys())
        .filter(|site| !protected.contains(*site))
        .cloned()
        .collect();
    let mut plan = SyncBackPlan::default();
    for site in sites {
        let seen = browser.remove(&site).unwrap_or_default();
        let mut jar = vault.remove(&site).unwrap_or_default();
        let base = baseline.get(&site).cloned().unwrap_or_default();
        if jar != base.vault {
            plan.stale_sites.insert(site.clone());
            plan.baseline.insert(site, base);
            continue;
        }
        for (key, previous) in &base.browser {
            // Disappearance of a stale value Chromium kept after a failed
            // replacement is not a logout of the newer session.
            if !seen.contains_key(key)
                && jar
                    .get(key)
                    .is_some_and(|saved| saved.value == previous.value)
                && let Some(saved) = jar.remove(key)
            {
                plan.deletes.push(CookieDelete::from_cookie(&saved));
            }
        }
        for (key, c) in &seen {
            let previous = base.browser.get(key);
            let saved = jar.get(key);
            if previous == Some(c) || saved == Some(c) {
                continue;
            }
            // Extending the lifetime of a stale value must not undo a rotation or logout
            // that Chromium failed to apply.
            if previous.is_some_and(|old| old.value == c.value)
                && !saved.is_some_and(|current| current.value == c.value)
            {
                continue;
            }
            plan.upserts.push(c.clone());
            jar.insert(key.clone(), c.clone());
        }
        let next = SiteBaseline {
            browser: seen,
            vault: jar,
        };
        if next != SiteBaseline::default() {
            plan.baseline.insert(site, next);
        }
    }
    plan
}

/// Expires exactly one cookie in Chromium, including its scope and partition. (URL-only deletion
/// also matches parent domains and cookies on other paths.)
async fn expire_cdp_cookie(cdp: &CdpClient, del: &CookieDelete) -> Result<()> {
    let domain = del.domain_bare();
    if domain.is_empty() {
        return Ok(());
    }
    let mut expired = json!({
        "name": del.name,
        "value": "expired",
        "url": format!("https://{domain}/"),
        "path": del.path,
        "secure": true,
        "httpOnly": true,
        "expires": 1,
    });
    if domain_scoped(&domain, del.host_only) {
        expired["domain"] = json!(format!(".{domain}"));
    }
    if let Some(pk) = &del.partition_key {
        expired["partitionKey"] = json!({
            "topLevelSite": pk.top_level_site,
            "hasCrossSiteAncestor": pk.has_cross_site_ancestor.unwrap_or(false),
        });
    }
    cdp.send(None, "Storage.setCookies", json!({ "cookies": [expired] }))
        .await?;
    Ok(())
}

/// Makes Chromium hold the vault's cookies for each of `sites` and nothing else, then re-baselines
/// those sites on what Chromium actually holds. A cookie only Chromium has (a profile cookie the
/// vault deleted meanwhile, or a value a newer push replaced) is expired first, so a push Chromium
/// rejects leaves no stale value behind to be sent or synced back.
async fn reset_sites(
    cdp: &CdpClient,
    baseline: &mut CookieBaseline,
    vault: &[SyncedCookie],
    sites: &BTreeSet<String>,
    protected: &ProtectedSites,
) -> Result<CookieSyncReport> {
    let vault = by_site(vault.iter().cloned());
    let browser = by_site(read_cdp_cookies(cdp).await?);
    let none = SiteJar::new();
    let mut push = Vec::new();
    for site in sites {
        let want = vault.get(site).unwrap_or(&none);
        let have = browser.get(site).unwrap_or(&none);
        for (key, c) in have {
            if protected.contains(site) {
                break;
            }
            if want.get(key).map(|w| &w.value) != Some(&c.value) {
                expire_cdp_cookie(cdp, &CookieDelete::from_cookie(c)).await?;
            }
        }
        push.extend(
            want.iter()
                .filter(|(key, c)| {
                    let current = have.get(*key);
                    current.is_none_or(|h| h.value != c.value)
                        || baseline.get(site).is_none_or(|base| {
                            base.vault.get(*key) != Some(*c) || base.browser.get(*key) != current
                        })
                })
                .map(|(_, c)| c.clone()),
        );
    }
    let report = push_cdp_cookies(cdp, &push, protected).await;
    let browser = by_site(read_cdp_cookies(cdp).await?);
    for site in sites {
        if protected.contains(site) {
            baseline.remove(site);
            continue;
        }
        let entry = SiteBaseline {
            vault: vault.get(site).cloned().unwrap_or_default(),
            browser: browser.get(site).cloned().unwrap_or_default(),
        };
        if entry == SiteBaseline::default() {
            baseline.remove(site);
        } else {
            baseline.insert(site.clone(), entry);
        }
    }
    Ok(report)
}

impl Drop for RunningBrowser {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

// ---------------------------------------------------------------------------------------------
// Device-bound sessions (DBSC)
// ---------------------------------------------------------------------------------------------

/// File in each identity's Chromium profile listing its device-local (protected) sites.
pub const PROTECTED_SITES_FILE: &str = "squishy-local-sites.json";

/// A site whose session stays in this device's Chromium. Its cookies are bound to a key only this
/// device holds (DBSC), or a person signed in here on purpose, so sync never exports or resets them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedSiteRecord {
    pub site_key: String,
    /// `dbsc` (Chromium reported a bound session), `login` (interactive sign-in) or `manual`.
    pub source: String,
    /// `manual`, `headerObserved`, `registrationObserved` or `refreshVerified`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub detected_at: i64,
    pub updated_at: i64,
}

#[derive(Serialize, Deserialize)]
struct ProtectedSitesFile {
    sites: Vec<ProtectedSiteRecord>,
}

/// How much a status proves. A record only ever moves up.
fn status_rank(status: &str) -> u8 {
    match status {
        "refreshVerified" => 3,
        "registrationObserved" => 2,
        "headerObserved" => 1,
        _ => 0,
    }
}

/// The site key a URL, origin, host or `host:port` names. A port or path is dropped, so a key
/// always matches the cookies and URLs it protects.
fn valid_site_key(site: &str) -> Result<String> {
    let raw = site.trim();
    let invalid =
        || bad_request("Expected an HTTP(S) site or hostname without credentials or spaces");
    ensure!(
        !raw.is_empty() && !raw.contains(char::is_whitespace) && !raw.contains(['\\', '\0']),
        invalid()
    );
    if let Ok(addr) = raw.parse::<std::net::IpAddr>() {
        return Ok(addr.to_string());
    }
    let authority = raw
        .split_once("://")
        .map_or(raw, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    ensure!(!authority.is_empty() && !authority.contains('@'), invalid());
    let url = if raw.contains("://") {
        url::Url::parse(raw).ok()
    } else {
        url::Url::parse(&format!("http://{raw}")).ok()
    };
    url.filter(|u| {
        matches!(u.scheme(), "http" | "https") && u.username().is_empty() && u.password().is_none()
    })
    .and_then(|u| site_key_for_host(u.host_str()?))
    .filter(|key| !key.contains(':') || key.parse::<std::net::IpAddr>().is_ok())
    .ok_or_else(invalid)
}

/// One identity's protected sites, mirrored in [`PROTECTED_SITES_FILE`]. Each change is written
/// before it is visible, so memory never claims a protection the file lacks. A file that cannot
/// be read marks the list damaged: every site then counts as protected and nothing overwrites the
/// file until it reads cleanly again.
#[derive(Clone)]
struct ProtectedSites {
    observer: Option<(String, BrowserObserverRef)>,
    path: PathBuf,
    state: Arc<RwLock<ProtectedState>>,
}

#[derive(Default)]
struct ProtectedState {
    sites: BTreeMap<String, ProtectedSiteRecord>,
    /// Why the file could not be read or written, until it succeeds.
    damaged: Option<String>,
    /// True when an in-memory update failed to flush to disk; reload retries writing before reading.
    unsaved_write: bool,
}

impl ProtectedSites {
    fn open(profile_dir: &Path) -> Self {
        let sites = Self {
            observer: None,
            path: profile_dir.join(PROTECTED_SITES_FILE),
            state: Arc::default(),
        };
        // A damaged file is remembered (see `reload`), never read as an empty list.
        if let Err(err) = sites.reload() {
            eprintln!("[Executor Browse] {err:#}");
        }
        sites
    }

    fn notify_change(&self) {
        if let Some((vault, observer)) = &self.observer
            && let Some(listener) = observer.get().and_then(std::sync::Weak::upgrade)
        {
            listener.sites_changed(vault);
        }
    }

    fn read_file(path: &Path) -> Result<BTreeMap<String, ProtectedSiteRecord>> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && !path.is_symlink() => {
                return Ok(BTreeMap::new());
            }
            Err(err) => {
                return Err(err).with_context(|| format!("Cannot read {}", path.display()));
            }
        };
        let file: ProtectedSitesFile = serde_json::from_slice(&bytes)
            .with_context(|| format!("Damaged device-local site list at {}", path.display()))?;
        let mut sites = BTreeMap::new();
        for mut record in file.sites {
            record.site_key = valid_site_key(&record.site_key)
                .with_context(|| format!("Invalid site in {}", path.display()))?;
            ensure!(
                sites.insert(record.site_key.clone(), record).is_none(),
                "Duplicate site in {}",
                path.display()
            );
        }
        Ok(sites)
    }

    fn write_file(path: &Path, sites: &BTreeMap<String, ProtectedSiteRecord>) -> Result<()> {
        let dir = path.parent().context("Missing profile directory")?;
        std::fs::create_dir_all(dir)?;
        let file = ProtectedSitesFile {
            sites: sites.values().cloned().collect(),
        };
        // NamedTempFile is created 0600 and renamed over the old list in one step.
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&serde_json::to_vec_pretty(&file)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(path)
            .with_context(|| format!("Cannot write {}", path.display()))?;
        Ok(())
    }

    /// Reads the file into `state` under its write lock, so no change interleaves. A failure
    /// keeps the last good list and marks it damaged. If an earlier write failed, retry flushing
    /// the in-memory protected sites first instead of discarding them for a stale file on disk.
    fn reload_locked(path: &Path, state: &mut ProtectedState) -> Result<()> {
        if state.unsaved_write {
            match Self::write_file(path, &state.sites) {
                Ok(()) => {
                    state.unsaved_write = false;
                    state.damaged = None;
                    return Ok(());
                }
                Err(err) => {
                    let reason = format!("{err:#}");
                    state.damaged = Some(reason.clone());
                    return Err(anyhow!(
                        "{reason}. Fix disk/permissions; until then every site stays on this device"
                    ));
                }
            }
        }
        match Self::read_file(path) {
            Ok(sites) => {
                state.sites = sites;
                state.damaged = None;
                Ok(())
            }
            Err(err) => {
                let reason = format!("{err:#}");
                state.damaged = Some(reason.clone());
                Err(anyhow!(
                    "{reason}. Fix or remove the file; until then every site stays on this device"
                ))
            }
        }
    }

    /// Replaces the in-memory list with the file's. Errors while the file is damaged.
    fn reload(&self) -> Result<()> {
        let mut state = self.state.write().expect("protected sites");
        Self::reload_locked(&self.path, &mut state)
    }

    fn mark_damaged(&self, reason: String) {
        let mut state = self.state.write().expect("protected sites");
        state.damaged = Some(reason);
        state.unsaved_write = true;
    }

    fn commit(
        &self,
        state: &mut ProtectedState,
        sites: BTreeMap<String, ProtectedSiteRecord>,
    ) -> Result<()> {
        if let Err(err) = Self::write_file(&self.path, &sites) {
            state.sites = sites;
            state.unsaved_write = true;
            state.damaged = Some(format!("{err:#}"));
            return Err(err);
        }
        state.sites = sites;
        state.unsaved_write = false;
        state.damaged = None;
        Ok(())
    }

    /// Why the file could not be read, if it cannot.
    fn damaged(&self) -> Option<String> {
        self.state.read().expect("protected sites").damaged.clone()
    }

    fn list(&self) -> Vec<ProtectedSiteRecord> {
        self.state
            .read()
            .expect("protected sites")
            .sites
            .values()
            .cloned()
            .collect()
    }

    /// The protected site keys. Errors while the list is damaged, since then any site may be.
    fn keys(&self) -> Result<BTreeSet<String>> {
        let state = self.state.read().expect("protected sites");
        if let Some(reason) = &state.damaged {
            bail!("{reason}. Sync of headless cookies is paused until it is fixed");
        }
        Ok(state.sites.keys().cloned().collect())
    }

    /// Whether `site` stays on this device. Every site does while the list is damaged.
    fn contains(&self, site: &str) -> bool {
        let state = self.state.read().expect("protected sites");
        state.damaged.is_some()
            || valid_site_key(site).is_ok_and(|key| state.sites.contains_key(&key))
    }

    /// Protects `site`, or upgrades its record. The first source is kept, the status only rises
    /// and a new session id replaces the old one.
    fn protect(
        &self,
        site: &str,
        source: &str,
        status: &str,
        session_id: Option<String>,
    ) -> Result<ProtectedSiteRecord> {
        let key = valid_site_key(site)?;
        let now = now_ms();
        let mut state = self.state.write().expect("protected sites");
        Self::reload_locked(&self.path, &mut state)?;
        let record = match state.sites.get(&key) {
            Some(old) => {
                let mut next = old.clone();
                if status_rank(status) > status_rank(&old.status) {
                    next.status = status.to_string();
                }
                if session_id.is_some() {
                    next.session_id = session_id;
                }
                if next == *old {
                    return Ok(next);
                }
                next.updated_at = now;
                next
            }
            None => ProtectedSiteRecord {
                site_key: key.clone(),
                source: source.to_string(),
                status: status.to_string(),
                session_id,
                detected_at: now,
                updated_at: now,
            },
        };
        let mut next = state.sites.clone();
        next.insert(key, record.clone());
        self.commit(&mut state, next)?;
        drop(state);
        self.notify_change();
        Ok(record)
    }

    fn unprotect(&self, site: &str) -> Result<bool> {
        let mut state = self.state.write().expect("protected sites");
        Self::reload_locked(&self.path, &mut state)?;
        let key = valid_site_key(site)?;
        if !state.sites.contains_key(&key) {
            return Ok(false);
        }
        let mut next = state.sites.clone();
        next.remove(&key);
        self.commit(&mut state, next)?;
        drop(state);
        self.notify_change();
        Ok(true)
    }
}

/// Chromium options taken from the daemon's environment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchEnv {
    /// `SQUISHY_DBSC_SOFTWARE_KEYS`: DBSC with Chromium's software test keys (no TPM). Linux
    /// only: elsewhere it would swap a hardware key for a software one.
    pub dbsc_software_keys: bool,
    /// `SQUISHY_CHROME_NO_SANDBOX`: for test machines without user namespaces.
    pub no_sandbox: bool,
    /// `--use-mock-keychain`. On by default everywhere: existing macOS profiles encrypt their
    /// data with the mock keychain. On macOS `SQUISHY_REAL_KEYCHAIN` turns it off, which lets
    /// Chromium bind sessions to the Secure Enclave.
    pub mock_keychain: bool,
    /// `SQUISHY_CHROME_EXTRA_ARGS` (see [`split_extra_args`]).
    pub extra_args: Vec<String>,
}

/// Splits extra Chromium switches on whitespace. Quotes group words, and a word that is not a
/// switch continues the one before it, so `--host-resolver-rules=MAP *.test 127.0.0.1` stays one
/// switch. (A stray word would otherwise be a second start URL, which headless Chromium refuses.)
fn split_extra_args(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let (mut word, mut quote, mut started) = (String::new(), None, false);
    for c in raw.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None if c == '"' || c == '\'' => (quote, started) = (Some(c), true),
            None if c.is_whitespace() => {
                if std::mem::take(&mut started) {
                    words.push(std::mem::take(&mut word));
                }
            }
            None => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        words.push(word);
    }
    let mut args: Vec<String> = Vec::new();
    for word in words {
        match args.last_mut() {
            Some(last) if !word.starts_with('-') => {
                last.push(' ');
                last.push_str(&word);
            }
            _ => args.push(word),
        }
    }
    args
}

impl LaunchEnv {
    pub fn from_env() -> Self {
        Self::from_vars(std::env::consts::OS, |name| std::env::var(name).ok())
    }

    /// The options for `platform` given its environment `var`.
    fn from_vars(platform: &str, var: impl Fn(&str) -> Option<String>) -> Self {
        let flag = |name: &str| {
            var(name).is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            })
        };
        Self {
            // Software keys are a Linux test aid; elsewhere the hardware key must stay.
            dbsc_software_keys: platform == "linux" && flag("SQUISHY_DBSC_SOFTWARE_KEYS"),
            no_sandbox: flag("SQUISHY_CHROME_NO_SANDBOX"),
            mock_keychain: !(platform == "macos" && flag("SQUISHY_REAL_KEYCHAIN")),
            extra_args: var("SQUISHY_CHROME_EXTRA_ARGS")
                .map(|v| split_extra_args(&v))
                .unwrap_or_default(),
        }
    }

    /// Whether Chromium can bind sessions to this device, and with what kind of key.
    fn dbsc_tier(&self, platform: &str) -> (bool, &'static str) {
        match platform {
            "linux" if self.dbsc_software_keys => (true, "software-testing"),
            "windows" => (true, "hardware"),
            "macos" if !self.mock_keychain => (true, "hardware"),
            _ => (false, "unsupported"),
        }
    }

    /// Why DBSC is unsupported where a setting could change that.
    fn dbsc_note(&self, platform: &str) -> Option<&'static str> {
        match platform {
            "macos" if self.mock_keychain => Some(
                "Chromium runs with --use-mock-keychain, so it cannot reach the Secure Enclave. \
                 Set SQUISHY_REAL_KEYCHAIN=1 for hardware-bound sessions (profiles created with \
                 the mock keychain then need to sign in again).",
            ),
            _ => None,
        }
    }

    pub fn dbsc_status(&self, protected_sites: Vec<ProtectedSiteRecord>) -> DbscCapabilityStatus {
        let platform = std::env::consts::OS;
        let (supported, tier) = self.dbsc_tier(platform);
        DbscCapabilityStatus {
            platform: platform.to_string(),
            supported,
            tier: tier.to_string(),
            note: self.dbsc_note(platform).map(str::to_string),
            protected_sites_error: None,
            protected_sites,
        }
    }
}

/// What this device's Chromium can do with device-bound sessions, and which sites it holds.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbscCapabilityStatus {
    pub platform: String,
    pub supported: bool,
    /// `hardware` (TPM or Secure Enclave), `software-testing` or `unsupported`.
    pub tier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Why the identity's protected-site list cannot be read. Every site stays local meanwhile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protected_sites_error: Option<String>,
    pub protected_sites: Vec<ProtectedSiteRecord>,
}

/// A site Chromium reported binding (or offering to bind) to this device.
#[derive(Debug, PartialEq, Eq)]
struct DbscSighting {
    site: String,
    status: &'static str,
    session_id: Option<String>,
}

/// Requests whose URL a later `Network.responseReceivedExtraInfo` may need, by CDP session.
type RequestUrls = HashMap<(Option<String>, String), String>;

const DBSC_HEADERS: [&str; 4] = [
    "secure-session-registration",
    "secure-session-challenge",
    "sec-session-registration",
    "sec-session-challenge",
];

/// Reads the DBSC sites one CDP event reports. `header_hints` also protects a site as soon as it
/// offers registration, which only matters where Chromium can bind sessions at all.
fn observe_dbsc(
    ev: &CdpEvent,
    requests: &mut RequestUrls,
    header_hints: bool,
) -> Vec<DbscSighting> {
    let params = &ev.params;
    let text = |v: Option<&Value>| v.and_then(Value::as_str).map(ToOwned::to_owned);
    let sighting = |site: Option<&Value>, status, session_id: Option<String>| {
        let site = site_key(site?.as_str()?)?;
        Some(DbscSighting {
            site,
            status,
            session_id,
        })
    };
    let offered = |headers: &Value| {
        header_hints
            && headers.as_object().is_some_and(|headers| {
                headers
                    .keys()
                    .any(|name| DBSC_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h)))
            })
    };
    match ev.method.as_str() {
        "Network.deviceBoundSessionsAdded" | "Network.deviceBoundSessionsAddedOrUpdated" => params
            .get("sessions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|session| {
                let key = session.get("key")?;
                sighting(key.get("site"), "registrationObserved", text(key.get("id")))
            })
            .collect(),
        "Network.deviceBoundSessionEventOccurred" => {
            if params.get("succeeded").and_then(Value::as_bool) == Some(false) {
                return Vec::new();
            }
            let status = if let Some(refresh) = params.get("refreshEventDetails") {
                match refresh.get("refreshResult").and_then(Value::as_str) {
                    Some("Refreshed" | "Succeeded") => "refreshVerified",
                    _ => return Vec::new(),
                }
            } else if params.get("creationEventDetails").is_some()
                || params.get("challengeEventDetails").is_some()
            {
                "registrationObserved"
            } else {
                return Vec::new();
            };
            sighting(params.get("site"), status, text(params.get("sessionId")))
                .into_iter()
                .collect()
        }
        "Network.responseReceived" if offered(&params["response"]["headers"]) => {
            sighting(params.pointer("/response/url"), "headerObserved", None)
                .into_iter()
                .collect()
        }
        "Network.requestWillBeSent" if header_hints => {
            if let (Some(id), Some(url)) = (
                text(params.get("requestId")),
                text(params.pointer("/request/url")),
            ) {
                if requests.len() >= 4096 {
                    requests.clear();
                }
                requests.insert((ev.session_id.clone(), id), url);
            }
            let redirect = &params["redirectResponse"];
            if offered(&redirect["headers"]) {
                return sighting(redirect.get("url"), "headerObserved", None)
                    .into_iter()
                    .collect();
            }
            Vec::new()
        }
        "Network.loadingFinished" | "Network.loadingFailed" => {
            if let Some(id) = text(params.get("requestId")) {
                requests.remove(&(ev.session_id.clone(), id));
            }
            Vec::new()
        }
        "Network.requestWillBeSentExtraInfo"
            if header_hints
                && params["headers"].as_object().is_some_and(|headers| {
                    headers
                        .keys()
                        .any(|name| name.eq_ignore_ascii_case("sec-secure-session-id"))
                }) =>
        {
            let url = text(params.get("requestId"))
                .and_then(|id| requests.get(&(ev.session_id.clone(), id)).cloned());
            match url {
                Some(url) => sighting(Some(&json!(url)), "headerObserved", None)
                    .into_iter()
                    .collect(),
                _ => Vec::new(),
            }
        }
        "Network.responseReceivedExtraInfo" if offered(&params["headers"]) => {
            let url = text(params.get("requestId"))
                .and_then(|id| requests.get(&(ev.session_id.clone(), id)).cloned());
            match url {
                Some(url) => sighting(Some(&json!(url)), "headerObserved", None)
                    .into_iter()
                    .collect(),
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

/// Turns on network events and DBSC tracking for one attached tab. Chromium builds without DBSC
/// reject the second call, which is fine: they never bind a session.
async fn enable_dbsc_tracking(cdp: &CdpClient, sid: &str) {
    let _ = cdp.send(Some(sid), "Network.enable", json!({})).await;
    let _ = cdp
        .send(
            Some(sid),
            "Network.enableDeviceBoundSessions",
            json!({ "enable": true }),
        )
        .await;
}

/// Attaches to a page target and prepares it for tools: page and runtime events, the agent
/// viewport and DBSC tracking.
async fn attach_page(cdp: &CdpClient, target_id: &str) -> Result<String> {
    let res = cdp
        .send(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
        )
        .await
        .with_context(|| format!("Target {target_id} not found"))?;
    let sid = res
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("Missing sessionId from Target.attachToTarget"))?
        .to_string();
    let _ = cdp.send(Some(&sid), "Page.enable", json!({})).await;
    let _ = cdp.send(Some(&sid), "Runtime.enable", json!({})).await;
    let _ = cdp
        .send(
            Some(&sid),
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": 1280,
                "height": 840,
                "deviceScaleFactor": 1,
                "mobile": false,
            }),
        )
        .await;
    enable_dbsc_tracking(cdp, &sid).await;
    Ok(sid)
}

/// Page targets as `(targetId, url)`.
async fn page_targets(cdp: &CdpClient) -> Result<Vec<(String, String)>> {
    let res = cdp.send(None, "Target.getTargets", json!({})).await?;
    Ok(res
        .get("targetInfos")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|t| t.get("type").and_then(Value::as_str) == Some("page"))
        .filter_map(|t| {
            let id = t.get("targetId").and_then(Value::as_str)?;
            let url = t
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("about:blank");
            Some((id.to_string(), url.to_string()))
        })
        .collect())
}

/// Waits up to `limit` for one of `methods` on session `sid`, tolerating a lagging channel.
async fn wait_for_event(
    events: &mut broadcast::Receiver<CdpEvent>,
    sid: &str,
    methods: &[&str],
    limit: Duration,
) -> Option<String> {
    timeout(limit, async {
        loop {
            match events.recv().await {
                Ok(ev)
                    if ev.session_id.as_deref() == Some(sid)
                        && methods.contains(&ev.method.as_str()) =>
                {
                    return Some(ev.method);
                }
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    })
    .await
    .ok()
    .flatten()
}

/// Path of the blank same-origin document `browser_fetch` runs in.
const FETCH_DOCUMENT_PATH: &str = "/__squishy_fetch__";

const BODY_LIMIT: usize = 1024 * 1024;

/// Runs one request with Chromium's network stack from a same-origin document, so Chromium adds
/// its own cookies and handles device-bound sessions (deferral, challenge, signed refresh).
const BROWSER_FETCH_SCRIPT: &str = r#"
(async (url, init, limit, origin) => {
  // The tab may have navigated since it was chosen: never send its cookies' requests from
  // another site's document.
  if (window.origin !== origin) return { originMismatch: String(window.origin) };
  const resp = await fetch(url, Object.assign({}, init, {
    credentials: 'include',
    redirect: 'manual',
    cache: 'no-store',
    signal: AbortSignal.timeout(25000),
  }));
  const headers = {};
  resp.headers.forEach((value, name) => {
    if (name.toLowerCase() !== 'set-cookie') headers[name] = value;
  });
  const chunks = [];
  let size = 0;
  let truncated = false;
  if (resp.body) {
    const reader = resp.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.length;
      if (size > limit) {
        truncated = true;
        await reader.cancel();
        break;
      }
    }
  }
  const bytes = new Uint8Array(Math.min(size, limit));
  let offset = 0;
  for (const chunk of chunks) {
    const n = Math.min(chunk.length, bytes.length - offset);
    bytes.set(chunk.subarray(0, n), offset);
    offset += n;
    if (offset >= bytes.length) break;
  }
  return {
    url: resp.url || url,
    status: resp.status,
    responseType: resp.type,
    headers,
    body: new TextDecoder().decode(bytes),
    truncated,
  };
})
"#;

fn valid_method(method: &str) -> bool {
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// What a takeover viewer sends to drive the tab.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum RemoteInput {
    #[serde(rename_all = "camelCase")]
    Mouse {
        /// `down`, `up` or `move`.
        event: String,
        x: f64,
        y: f64,
        #[serde(default)]
        button: Option<String>,
        #[serde(default)]
        click_count: Option<u32>,
        #[serde(default)]
        modifiers: Option<u32>,
    },
    #[serde(rename_all = "camelCase")]
    Wheel {
        x: f64,
        y: f64,
        #[serde(default)]
        delta_x: f64,
        #[serde(default)]
        delta_y: f64,
        #[serde(default)]
        modifiers: Option<u32>,
    },
    #[serde(rename_all = "camelCase")]
    Key {
        /// `down` or `up`.
        event: String,
        key: String,
        #[serde(default)]
        code: String,
        #[serde(default)]
        text: Option<String>,
        #[serde(default)]
        key_code: Option<i64>,
        #[serde(default)]
        modifiers: Option<u32>,
    },
    Text {
        text: String,
    },
    Navigate {
        url: String,
    },
}

impl RemoteInput {
    /// The CDP command for this input.
    fn command(&self) -> Result<(&'static str, Value)> {
        Ok(match self {
            RemoteInput::Mouse {
                event,
                x,
                y,
                button,
                click_count,
                modifiers,
            } => {
                let kind = match event.as_str() {
                    "down" => "mousePressed",
                    "up" => "mouseReleased",
                    "move" => "mouseMoved",
                    other => bail!(bad_request(format!("Unknown mouse event '{other}'"))),
                };
                let button =
                    button
                        .as_deref()
                        .unwrap_or(if kind == "mouseMoved" { "none" } else { "left" });
                ensure!(
                    matches!(button, "none" | "left" | "middle" | "right"),
                    bad_request(format!("Unknown mouse button '{button}'"))
                );
                (
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": kind,
                        "x": x,
                        "y": y,
                        "button": button,
                        "clickCount": click_count.unwrap_or(u32::from(kind != "mouseMoved")),
                        "modifiers": modifiers.unwrap_or(0),
                    }),
                )
            }
            RemoteInput::Wheel {
                x,
                y,
                delta_x,
                delta_y,
                modifiers,
            } => (
                "Input.dispatchMouseEvent",
                json!({
                    "type": "mouseWheel",
                    "x": x,
                    "y": y,
                    "deltaX": delta_x,
                    "deltaY": delta_y,
                    "modifiers": modifiers.unwrap_or(0),
                }),
            ),
            RemoteInput::Key {
                event,
                key,
                code,
                text,
                key_code,
                modifiers,
            } => {
                let text = text.as_deref().filter(|t| !t.is_empty());
                let kind = match event.as_str() {
                    "down" if text.is_some() => "keyDown",
                    "down" => "rawKeyDown",
                    "up" => "keyUp",
                    other => bail!(bad_request(format!("Unknown key event '{other}'"))),
                };
                let mut params = json!({
                    "type": kind,
                    "key": key,
                    "code": code,
                    "modifiers": modifiers.unwrap_or(0),
                });
                if let Some(vk) = key_code {
                    params["windowsVirtualKeyCode"] = json!(vk);
                    params["nativeVirtualKeyCode"] = json!(vk);
                }
                if let (Some(t), "keyDown") = (text, kind) {
                    params["text"] = json!(t);
                    params["unmodifiedText"] = json!(t);
                }
                ("Input.dispatchKeyEvent", params)
            }
            RemoteInput::Text { text } => ("Input.insertText", json!({ "text": text })),
            RemoteInput::Navigate { url } => {
                ensure!(
                    valid_http_url(url),
                    bad_request("Expected a valid http:// or https:// URL")
                );
                ("Page.navigate", json!({ "url": url.trim() }))
            }
        })
    }
}

/// Controls a tab's screencast (see [`VaultBrowser::start_screencast`]).
#[derive(Clone)]
pub struct Screencast {
    cdp: Arc<CdpClient>,
    sid: String,
}

fn screencast_params() -> Value {
    json!({
        "format": "jpeg",
        "quality": 75,
        "maxWidth": 1280,
        "maxHeight": 840,
    })
}

impl Screencast {
    pub async fn input(&self, input: &RemoteInput) -> Result<()> {
        let (method, params) = input.command()?;
        self.cdp.send(Some(&self.sid), method, params).await?;
        Ok(())
    }

    /// Asks for a fresh frame stream. Chromium sends a frame at once, even for an idle page.
    pub async fn restart(&self) -> Result<()> {
        let _ = self
            .cdp
            .send(Some(&self.sid), "Page.stopScreencast", json!({}))
            .await;
        self.cdp
            .send(Some(&self.sid), "Page.startScreencast", screencast_params())
            .await?;
        Ok(())
    }

    pub async fn stop(&self) {
        let _ = self
            .cdp
            .send(Some(&self.sid), "Page.stopScreencast", json!({}))
            .await;
    }
}

/// One JPEG of the tab's viewport, base64.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreencastFrame {
    pub data: String,
    pub device_width: f64,
    pub device_height: f64,
}

pub enum ScreencastEvent {
    Frame(ScreencastFrame),
    /// The tab's main frame moved to this URL.
    Navigated(String),
    /// Nothing arrived in time. A frame lost to a lagging channel was never acknowledged, which
    /// stalls the stream, so callers restart it.
    Idle,
    Closed,
}

/// The frames of a [`Screencast`], acknowledged as they are read.
pub struct ScreencastFrames {
    cast: Screencast,
    events: broadcast::Receiver<CdpEvent>,
}

impl ScreencastFrames {
    pub async fn next(&mut self, wait: Duration) -> ScreencastEvent {
        let sid = self.cast.sid.clone();
        let next = timeout(wait, async {
            loop {
                match self.events.recv().await {
                    Ok(ev) if ev.session_id.as_deref() == Some(sid.as_str()) => {
                        match ev.method.as_str() {
                            "Page.screencastFrame" => return Some(ev.params),
                            "Page.frameNavigated"
                                if ev.params.pointer("/frame/parentId").is_none() =>
                            {
                                return Some(json!({
                                    "navigated": ev.params.pointer("/frame/url").cloned()
                                }));
                            }
                            _ => {}
                        }
                    }
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        })
        .await;
        let params = match next {
            Err(_) => return ScreencastEvent::Idle,
            Ok(None) => return ScreencastEvent::Closed,
            Ok(Some(params)) => params,
        };
        if let Some(url) = params.get("navigated") {
            return ScreencastEvent::Navigated(url.as_str().unwrap_or_default().to_string());
        }
        if let Some(ack) = params.get("sessionId") {
            let _ = self
                .cast
                .cdp
                .send(
                    Some(&sid),
                    "Page.screencastFrameAck",
                    json!({ "sessionId": ack }),
                )
                .await;
        }
        let dimension = |name: &str, fallback: f64| {
            params
                .pointer(&format!("/metadata/{name}"))
                .and_then(Value::as_f64)
                .filter(|v| *v > 0.0)
                .unwrap_or(fallback)
        };
        ScreencastEvent::Frame(ScreencastFrame {
            data: params
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            device_width: dimension("deviceWidth", 1280.0),
            device_height: dimension("deviceHeight", 840.0),
        })
    }
}

/// Fingerprint the whole cookie so attribute-only changes also stay local.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CookieFingerprint([u8; 32]);

impl CookieFingerprint {
    fn of(c: &SyncedCookie) -> Self {
        Self(*blake3::hash(&serde_json::to_vec(c).expect("serializable cookie")).as_bytes())
    }
}

/// Peer pushes are paused for the whole sign-in, so every changed cookie belongs here.
fn takeover_sites(
    browser: &[SyncedCookie],
    before: &BTreeSet<CookieFingerprint>,
) -> BTreeSet<String> {
    browser
        .iter()
        .filter(|c| !before.contains(&CookieFingerprint::of(c)))
        .filter_map(|c| site_key(&c.domain_bare()))
        .collect()
}

/// How long a sign-in takeover may hold its tab.
const TAKEOVER_TTL_MS: i64 = 60 * 60 * 1000;

/// Only the registry owns the exclusive lock. Viewer handles cannot prolong it.
struct ActiveTakeover {
    takeover: Takeover,
    hold: OwnedRwLockWriteGuard<()>,
}

/// A person signing in to a site in one headless tab through the live view while agents wait.
#[derive(Clone)]
pub struct Takeover {
    pub id: String,
    pub(crate) token: Arc<str>,
    pub(crate) url: String,
    pub(crate) reason: Option<String>,
    pub vault_id: String,
    pub tab_id: String,
    pub site_key: String,
    pub expires_at: i64,
    /// Chromium's cookies when the takeover started.
    cookies_before: Arc<BTreeSet<CookieFingerprint>>,
}

impl Takeover {
    /// Constant-time check of the viewer's one-time token.
    pub fn token_matches(&self, token: &str) -> bool {
        blake3::hash(token.as_bytes()) == blake3::hash(self.token.as_bytes())
    }
}

/// A finished takeover and the sites it protected besides its own.
pub struct FinishedTakeover {
    pub takeover: Takeover,
    pub protected_sites: Vec<String>,
    /// On failure the vault stays locked and the caller can retry finishing.
    pub error: Option<String>,
}

/// A started takeover and the token for its live view.
pub struct StartedTakeover {
    pub takeover: Takeover,
    pub token: String,
    pub tab: OpenTabResult,
}

/// Whether [`VaultBrowser::open`] loads the identity's synced storage into the page.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hydration {
    Auto,
    Force,
    /// A device-local sign-in starts from the site's own state.
    Skip,
}

/// One isolated Chromium instance + profile (`<data_dir>/profiles/<vault_id>`) per vault.
#[derive(Clone)]
pub struct VaultBrowser {
    vault_id: String,
    state: Arc<Mutex<Option<RunningBrowser>>>,
    profile_dir: PathBuf,
    store: SyncStore,
    headed: bool,
    launch_env: Arc<LaunchEnv>,
    protected: ProtectedSites,
    /// A tool holds shared access through the last CDP call. A login holds exclusive access
    /// from before the initial cookie snapshot through protection of every changed site.
    access: Arc<tokio::sync::RwLock<()>>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserStatus {
    pub vault_id: String,
    pub profile_dir: String,
    pub running: bool,
    pub headed: bool,
    pub cookies_applied: usize,
    pub cookies_failed: usize,
    pub open_tabs: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chrome_path: Option<String>,
    pub dbsc: DbscCapabilityStatus,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieSyncReport {
    pub applied: usize,
    pub failed: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteTab {
    pub tab_id: String,
    pub url: String,
    pub title: String,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HydrationInfo {
    pub origin: String,
    pub local_storage_keys: usize,
    pub indexed_db_dbs: usize,
    pub indexed_db_records: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub opfs_files: usize,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenTabResult {
    pub tab_id: String,
    pub url: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hydrated: Option<HydrationInfo>,
    pub image: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TabScreenshot {
    pub tab_id: String,
    pub url: String,
    pub title: String,
    pub image: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClickRequest {
    #[serde(default)]
    pub selector: Option<String>,
    #[serde(default)]
    pub x: Option<f64>,
    #[serde(default)]
    pub y: Option<f64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypeRequest {
    #[serde(default)]
    pub selector: Option<String>,
    pub text: String,
    #[serde(default)]
    pub enter: bool,
}

pub fn discover_chromium() -> Result<PathBuf> {
    let explicit = std::env::var_os("SQ_CHROME")
        .or_else(|| std::env::var_os("SQUISHY_CHROME"))
        .map(PathBuf::from);
    #[cfg(windows)]
    let explicit = explicit.or_else(|| {
        let chrome = std::env::current_exe().ok()?.parent()?.join("chrome.exe");
        chrome.is_file().then_some(chrome)
    });
    let playwright = std::env::home_dir().map(|home| {
        std::env::var_os("PLAYWRIGHT_BROWSERS_PATH")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| {
                home.join(if cfg!(target_os = "macos") {
                    "Library/Caches/ms-playwright"
                } else {
                    ".cache/ms-playwright"
                })
            })
    });
    // A packaged browser can use its own sandbox helper or AppArmor policy.
    // Snap wrappers discovered on PATH may hide the profile under $HOME.
    #[cfg(target_os = "linux")]
    let installed = &[
        "/opt/google/chrome/chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/google-chrome",
        "/opt/squishy-browser/chrome",
        "/usr/bin/chromium",
    ];
    #[cfg(not(target_os = "linux"))]
    let installed: &[&str] = &[];
    find_chromium(explicit, installed, playwright)
}

fn find_chromium(
    explicit: Option<PathBuf>,
    installed: &[&str],
    playwright: Option<PathBuf>,
) -> Result<PathBuf> {
    if let Some(path) = explicit.filter(|p| p.is_file()) {
        return Ok(path);
    }
    for path in installed {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
    }
    if let Some(pw_dir) = playwright
        && let Ok(entries) = std::fs::read_dir(pw_dir)
    {
        let mut candidates: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("chromium-"))
            })
            .collect();
        candidates.sort();
        candidates.reverse();
        for dir in candidates {
            for rel in [
                #[cfg(windows)]
                "chrome-win64/chrome.exe",
                #[cfg(windows)]
                "chrome-win/chrome.exe",
                "chrome-linux64/chrome",
                "chrome-linux-arm64/chrome",
                "chrome-linux/chrome",
                "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
                "chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
                "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
            ] {
                let bin = dir.join(rel);
                if bin.is_file() {
                    return Ok(bin);
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let executor = PathBuf::from("/opt/executor-browser/chrome");
        if executor.is_file() {
            return Ok(executor);
        }
    }
    #[cfg(target_os = "macos")]
    for app in [
        "Chromium",
        "Google Chrome",
        "Google Chrome for Testing",
        "Executor Browser",
    ] {
        let path = PathBuf::from(format!("/Applications/{app}.app/Contents/MacOS/{app}"));
        if path.is_file() {
            return Ok(path);
        }
    }
    for name in [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
    ] {
        if let Ok(output) = std::process::Command::new("which").arg(name).output()
            && output.status.success()
        {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !path.is_empty() {
                let p = PathBuf::from(path);
                if p.is_file() {
                    return Ok(p);
                }
            }
        }
    }
    bail!(
        "Could not find Chromium. Install Chromium or Google Chrome, run npx playwright install chromium, or set SQ_CHROME to a Chromium executable."
    )
}

/// Chromium features for DBSC with software keys, for machines without a TPM (testing only).
#[cfg(target_os = "linux")]
const DBSC_SOFTWARE_KEY_FEATURES: &str = "--enable-features=DeviceBoundSessions,DeviceBoundSessionsBypassDeferralsForRefreshRequests,EnableBoundSessionCredentialsSoftwareKeysForManualTesting";

fn chromium_command(chrome: &Path, profile_dir: &Path, headed: bool, env: &LaunchEnv) -> Command {
    let mut cmd = Command::new(chrome);
    if !headed {
        cmd.args(["--headless=new", "--disable-gpu"]);
    }
    cmd.args([
        // The agent profile already belongs to this sq. Don't start a bundled service.
        "--squishy-no-sidecar",
        "--executor-disable-agent-server",
        "--disable-dev-shm-usage",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-sync",
        // Disable Chrome DICE AccountReconcilor so stock Chromium/Chrome never calls
        // accounts.google.com/Logout when synced Google cookies have no browser token.
        "--allow-browser-signin=false",
        "--disable-blink-features=AutomationControlled",
        "--password-store=basic",
        "--window-size=1280,840",
        "--remote-debugging-port=0",
    ]);
    if env.mock_keychain {
        cmd.arg("--use-mock-keychain");
    }
    #[cfg(target_os = "linux")]
    if env.dbsc_software_keys {
        cmd.arg("--squishy-enable-dbsc-software-keys");
        cmd.arg(DBSC_SOFTWARE_KEY_FEATURES);
    }
    if env.no_sandbox {
        cmd.arg("--no-sandbox");
    }
    cmd.args(&env.extra_args)
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

async fn read_devtools_url(
    lines: &mut tokio::io::Lines<impl tokio::io::AsyncBufRead + Unpin>,
) -> Result<String> {
    let mut failure = "Chromium exited before printing DevTools URL";
    while let Some(line) = lines.next_line().await? {
        if let Some((_, url)) = line.split_once("DevTools listening on ") {
            return Ok(url.trim().to_owned());
        }
        // Browser stderr can contain private profile data. Only return known diagnoses.
        if cfg!(target_os = "linux") {
            if line.contains("Running as root without") {
                failure = "Chromium requires a non-root user. Run sq as a regular user.";
            } else if line.contains("No usable sandbox")
                || line.contains("SUID sandbox helper binary was found")
                || line.contains("Failed to move to new namespace")
                || (line.contains("sandbox/linux/services/credentials.cc")
                    && line.contains("Permission denied"))
            {
                failure = "Chromium could not start its sandbox. Install a system package with sandbox support, such as the Ubuntu .deb for Executor Browse or Google Chrome. To select an installed browser, set SQ_CHROME before restarting sq.";
            }
        }
    }
    bail!("{failure}")
}

fn cookie_to_cdp(c: &SyncedCookie) -> Option<Value> {
    let domain_bare = c.domain_bare();
    if domain_bare.is_empty() || (c.name.is_empty() && c.value.is_empty()) {
        return None;
    }
    let path = if c.path.starts_with('/') {
        c.path.as_str()
    } else {
        "/"
    };
    let is_host_prefix = c.name.starts_with("__Host-");
    let scheme = if c.secure || is_host_prefix || c.name.starts_with("__Secure-") {
        "https"
    } else {
        "http"
    };
    let url = format!("{scheme}://{domain_bare}{path}");
    let mut obj = serde_json::Map::new();
    obj.insert("name".into(), Value::String(c.name.clone()));
    obj.insert("value".into(), Value::String(c.value.clone()));
    obj.insert("url".into(), Value::String(url));
    obj.insert("path".into(), Value::String(path.to_string()));
    obj.insert("secure".into(), Value::Bool(c.secure || is_host_prefix));
    obj.insert("httpOnly".into(), Value::Bool(c.http_only));
    if domain_scoped(&domain_bare, c.host_only) && !is_host_prefix {
        obj.insert("domain".into(), Value::String(format!(".{domain_bare}")));
    }
    match c.same_site.to_ascii_lowercase().as_str() {
        "no_restriction" | "none" if c.secure => {
            obj.insert("sameSite".into(), Value::String("None".into()));
        }
        "lax" => {
            obj.insert("sameSite".into(), Value::String("Lax".into()));
        }
        "strict" => {
            obj.insert("sameSite".into(), Value::String("Strict".into()));
        }
        _ => {}
    }
    if !c.session
        && let Some(exp) = c.expiration_date
        && exp.is_finite()
        && exp > 0.0
    {
        obj.insert("expires".into(), json!(exp));
    }
    if let Some(pk) = &c.partition_key
        && let Some(top) = &pk.top_level_site
        && !top.is_empty()
    {
        obj.insert(
            "partitionKey".into(),
            json!({
                "topLevelSite": top,
                "hasCrossSiteAncestor": pk.has_cross_site_ancestor.unwrap_or(false),
            }),
        );
    }
    Some(Value::Object(obj))
}

async fn push_cdp_cookies(
    cdp: &CdpClient,
    cookies: &[SyncedCookie],
    protected: &ProtectedSites,
) -> CookieSyncReport {
    let mut applied = 0usize;
    let mut failed = 0usize;
    // Registration can arrive during a previous CDP call, including a failed batch.
    let eligible = |cookie: &&SyncedCookie| !protected.contains(&cookie.domain_bare());
    for batch in cookies.chunks(200) {
        let chunk: Vec<Value> = batch
            .iter()
            .filter(eligible)
            .filter_map(cookie_to_cdp)
            .collect();
        if chunk.is_empty() {
            continue;
        }
        if cdp
            .send(None, "Storage.setCookies", json!({ "cookies": chunk }))
            .await
            .is_ok()
        {
            applied += chunk.len();
        } else {
            for single in batch.iter().filter(eligible).filter_map(cookie_to_cdp) {
                if cdp
                    .send(None, "Storage.setCookies", json!({ "cookies": [single] }))
                    .await
                    .is_ok()
                {
                    applied += 1;
                } else {
                    failed += 1;
                }
            }
        }
    }
    CookieSyncReport { applied, failed }
}

impl VaultBrowser {
    fn new(
        data_dir: &Path,
        vault_id: &str,
        store: SyncStore,
        headed: bool,
        launch_env: Arc<LaunchEnv>,
    ) -> Self {
        let profile_dir = data_dir.join("profiles").join(vault_id);
        Self {
            vault_id: vault_id.to_string(),
            state: Arc::new(Mutex::new(None)),
            protected: ProtectedSites::open(&profile_dir),
            profile_dir,
            store,
            headed,
            launch_env,
            access: Arc::default(),
        }
    }

    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    pub async fn is_running(&self) -> bool {
        self.state.lock().await.is_some()
    }

    /// Sites whose sessions stay in this device's Chromium.
    pub fn protected_sites(&self) -> Vec<ProtectedSiteRecord> {
        self.protected.list()
    }

    /// Whether `site` (a site key, host or URL) is device-local.
    pub fn is_site_protected(&self, site: &str) -> bool {
        self.protected.reload().is_err() || self.protected.contains(site)
    }

    /// Keeps `site`'s session in this Chromium from now on: sync stops exporting its cookies and
    /// never resets them to the vault's copy.
    pub fn protect_site(
        &self,
        site: &str,
        source: &str,
        status: &str,
        session_id: Option<String>,
    ) -> Result<ProtectedSiteRecord> {
        self.protected.protect(site, source, status, session_id)
    }

    /// Lets `site` sync again. As for any site without a baseline, the vault's copy then wins if
    /// it holds cookies for the site, and otherwise Chromium's session is shared.
    pub fn unprotect_site(&self, site: &str) -> Result<bool> {
        self.protected.unprotect(site)
    }

    /// Expires every cookie of `site` in the running Chromium (none if it is not running).
    pub async fn clear_site_cookies(&self, site: &str) -> Result<usize> {
        let key = site_key(site).ok_or_else(|| bad_request(format!("'{site}' is not a site")))?;
        let mut guard = self.state.lock().await;
        let Some(running) = guard.as_mut() else {
            return Ok(0);
        };
        let mut cleared = 0;
        for c in read_cdp_cookies(&running.cdp).await? {
            if site_key(&c.domain_bare()).as_deref() == Some(key.as_str()) {
                expire_cdp_cookie(&running.cdp, &CookieDelete::from_cookie(&c)).await?;
                cleared += 1;
            }
        }
        running.cookie_baseline.remove(&key);
        Ok(cleared)
    }

    pub fn dbsc_status(&self) -> DbscCapabilityStatus {
        // Include damage discovered since launch in the diagnostic response.
        let _ = self.protected.reload();
        let mut status = self.launch_env.dbsc_status(self.protected_sites());
        status.protected_sites_error = self.protected.damaged();
        status
    }

    pub(crate) fn tool_access(&self) -> Result<OwnedRwLockReadGuard<()>> {
        self.access.clone().try_read_owned().map_err(|_| http_err(
            axum::http::StatusCode::LOCKED,
            "Interactive sign-in is active for this identity. Finish sign-in before running browser tools",
        ))
    }

    pub fn takeover_active(&self) -> bool {
        self.access.try_read().is_err()
    }

    /// Fingerprints of the cookies Chromium holds now (empty if it is not running).
    async fn cookie_fingerprints(&self) -> Result<BTreeSet<CookieFingerprint>> {
        let guard = self.state.lock().await;
        let Some(running) = guard.as_ref() else {
            return Ok(BTreeSet::new());
        };
        Ok(read_cdp_cookies(&running.cdp)
            .await?
            .iter()
            .map(CookieFingerprint::of)
            .collect())
    }

    /// Also protect identity providers visited during the sign-in.
    async fn protect_takeover_sites(
        &self,
        before: &BTreeSet<CookieFingerprint>,
    ) -> Result<Vec<String>> {
        let browser = {
            let guard = self.state.lock().await;
            let Some(running) = guard.as_ref() else {
                return Ok(Vec::new());
            };
            read_cdp_cookies(&running.cdp).await?
        };
        self.protected.reload()?;
        let mut protected = Vec::new();
        for site in takeover_sites(&browser, before) {
            if !self.protected.contains(&site) {
                self.protect_site(&site, "login", "manual", None)?;
                protected.push(site);
            }
        }
        Ok(protected)
    }

    /// Capture cookies created, modified or deleted inside headless Chromium (e.g. by an agent or
    /// remote login) and commit them as a causal cookie delta so paired peers receive them over iroh.
    /// Protected sites are skipped (see [`plan_sync_back`]).
    pub async fn sync_back_cookies(&self) -> Result<usize> {
        // A sign-in in progress may be setting cookies for sites it has not protected yet.
        let Ok(_access) = self.access.try_read() else {
            return Ok(0);
        };
        // Held throughout so a live delta from another device cannot interleave with the
        // read-compare-commit below and the baseline update.
        let mut guard = self.state.lock().await;
        let Some(running) = guard.as_mut() else {
            return Ok(0);
        };
        let browser = read_cdp_cookies(&running.cdp).await?;
        let existing = self.store.all_cookies(self.vault_id.clone()).await?;
        self.protected.reload()?;
        let plan = plan_sync_back(
            browser,
            &existing,
            &running.cookie_baseline,
            &self.protected.keys()?,
        );
        let count = plan.upserts.len() + plan.deletes.len();
        if count > 0 {
            let device = format!("headless:{}", self.store.node_id());
            // Fails, leaving the baseline as it was, if another device changed one of these sites
            // after `existing` was read. The next sync-back then resets that site instead.
            self.store
                .apply_cookie_delta(
                    self.vault_id.clone(),
                    device,
                    plan.upserts,
                    plan.deletes,
                    existing.clone(),
                    Source::Headless,
                )
                .await?;
        }
        running.cookie_baseline = plan.baseline;
        if !plan.stale_sites.is_empty() {
            let report = reset_sites(
                &running.cdp,
                &mut running.cookie_baseline,
                &existing,
                &plan.stale_sites,
                &self.protected,
            )
            .await?;
            running.cookies_applied += report.applied;
            running.cookies_failed += report.failed;
        }
        Ok(count)
    }

    pub async fn shutdown(&self) {
        let mut guard = self.state.lock().await;
        if let Some(mut running) = guard.take() {
            let _ = running.cdp.send(None, "Browser.close", json!({})).await;
            let _ = timeout(Duration::from_secs(3), running.child.wait()).await;
            let _ = running.child.start_kill();
        }
    }

    async fn launch_locked(&self, guard: &mut Option<RunningBrowser>) -> Result<()> {
        if let Some(running) = guard.as_mut() {
            if running.child.try_wait()?.is_none()
                && running
                    .cdp
                    .send(None, "Browser.getVersion", json!({}))
                    .await
                    .is_ok()
            {
                return Ok(());
            }
            *guard = None;
        }

        // The file decides which sites the reset below must leave alone. If it cannot be read,
        // do not launch rather than overwrite a device-bound session.
        self.protected.reload()?;

        let chrome = discover_chromium()?;
        let profile_dir = &self.profile_dir;
        std::fs::create_dir_all(profile_dir)?;
        for lock in ["SingletonLock", "SingletonSocket", "SingletonCookie"] {
            let _ = std::fs::remove_file(profile_dir.join(lock));
        }

        if self.headed
            && cfg!(target_os = "linux")
            && std::env::var("DISPLAY")
                .map(|v| v.trim().is_empty())
                .unwrap_or(true)
            && std::env::var("WAYLAND_DISPLAY")
                .map(|v| v.trim().is_empty())
                .unwrap_or(true)
        {
            bail!(
                "--headed on Linux requires DISPLAY or WAYLAND_DISPLAY (e.g. run under `xvfb-run -a`)"
            );
        }

        let mut cmd = chromium_command(&chrome, profile_dir, self.headed, &self.launch_env);
        let mut child = cmd
            .spawn()
            .with_context(|| format!("Failed to spawn Chromium at {}", chrome.display()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("Missing Chromium stderr"))?;
        let mut lines = BufReader::new(stderr).lines();
        let ws_url = timeout(Duration::from_secs(15), read_devtools_url(&mut lines))
            .await
            .context("Timed out waiting for Chromium DevTools endpoint")??;

        // Keep draining stderr in background so Chromium never blocks on a full pipe.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

        let cdp = Arc::new(
            CdpClient::connect(
                &ws_url,
                self.protected.clone(),
                self.dbsc_status().supported,
            )
            .await?,
        );
        // Track the startup tab too. Enabling DBSC on a tab also replays the sessions Chromium
        // already holds, so sites bound before a restart are protected again.
        let mut sessions = HashMap::new();
        for (target_id, _) in page_targets(&cdp).await.unwrap_or_default() {
            if let Ok(sid) = attach_page(&cdp, &target_id).await {
                sessions.insert(target_id, sid);
            }
        }

        // An empty site bundle is a logout. Reconcile those sites too,
        // but leave never-synced sites alone after an interrupted tool call.
        let mut sites: BTreeSet<String> = self
            .store
            .site_heads(self.vault_id.clone())
            .await?
            .into_iter()
            .map(|head| head.site_key)
            .collect();
        let persisted = self.store.all_cookies(self.vault_id.clone()).await?;
        sites.extend(persisted.iter().filter_map(|c| site_key(&c.domain_bare())));
        sites.retain(|site| !self.protected.contains(site));
        let mut cookie_baseline = CookieBaseline::new();
        let report = reset_sites(
            &cdp,
            &mut cookie_baseline,
            &persisted,
            &sites,
            &self.protected,
        )
        .await?;

        *guard = Some(RunningBrowser {
            child,
            cdp,
            cookies_applied: report.applied,
            cookies_failed: report.failed,
            chrome_path: chrome.display().to_string(),
            sessions,
            cookie_baseline,
        });
        Ok(())
    }

    pub async fn ensure_started(&self) -> Result<()> {
        let mut guard = self.state.lock().await;
        self.launch_locked(&mut guard).await
    }

    pub async fn apply_cookie_delta(
        &self,
        upserts: &[SyncedCookie],
        deletes: &[CookieDelete],
    ) -> Result<CookieSyncReport> {
        // Finish reconciles with the current vault after all sign-in sites are protected.
        let Ok(_access) = self.access.try_read() else {
            return Ok(CookieSyncReport {
                applied: 0,
                failed: 0,
            });
        };
        let mut guard = self.state.lock().await;
        self.launch_locked(&mut guard).await?;
        let running = guard.as_mut().unwrap();
        self.protected.reload()?;
        // Reset each touched site to the vault as a whole. Chromium's own unsynced changes to that
        // site lose to the other device's, so Chromium never holds a mix of the two sessions.
        // Device-bound sessions stay as they are.
        let sites: BTreeSet<String> = deletes
            .iter()
            .map(CookieDelete::domain_bare)
            .chain(upserts.iter().map(SyncedCookie::domain_bare))
            .filter_map(|domain| site_key(&domain))
            .filter(|site| !self.protected.contains(site))
            .collect();
        if sites.is_empty() {
            return Ok(CookieSyncReport {
                applied: 0,
                failed: 0,
            });
        }
        let vault = self.store.all_cookies(self.vault_id.clone()).await?;
        let report = reset_sites(
            &running.cdp,
            &mut running.cookie_baseline,
            &vault,
            &sites,
            &self.protected,
        )
        .await?;
        running.cookies_applied += report.applied;
        running.cookies_failed += report.failed;
        Ok(report)
    }

    pub async fn status(&self) -> BrowserStatus {
        let guard = self.state.lock().await;
        let Some(running) = guard.as_ref() else {
            return BrowserStatus {
                vault_id: self.vault_id.clone(),
                profile_dir: self.profile_dir.display().to_string(),
                running: false,
                headed: self.headed,
                cookies_applied: 0,
                cookies_failed: 0,
                open_tabs: 0,
                chrome_path: None,
                dbsc: self.dbsc_status(),
            };
        };
        let cdp = running.cdp.clone();
        let cookies_applied = running.cookies_applied;
        let cookies_failed = running.cookies_failed;
        let chrome_path = Some(running.chrome_path.clone());
        drop(guard);

        let open_tabs = page_targets(&cdp).await.map(|t| t.len()).unwrap_or(0);
        BrowserStatus {
            vault_id: self.vault_id.clone(),
            profile_dir: self.profile_dir.display().to_string(),
            running: true,
            headed: self.headed,
            cookies_applied,
            cookies_failed,
            open_tabs,
            chrome_path,
            dbsc: self.dbsc_status(),
        }
    }

    async fn get_cdp(&self) -> Result<Arc<CdpClient>> {
        let mut guard = self.state.lock().await;
        self.launch_locked(&mut guard).await?;
        Ok(guard.as_ref().unwrap().cdp.clone())
    }

    async fn session_for_target(&self, target_id: &str) -> Result<(Arc<CdpClient>, String)> {
        let mut guard = self.state.lock().await;
        self.launch_locked(&mut guard).await?;
        let running = guard.as_mut().unwrap();
        let cdp = running.cdp.clone();
        if let Some(sid) = running.sessions.get(target_id).cloned() {
            return Ok((cdp, sid));
        }
        let sid = attach_page(&cdp, target_id).await?;
        running.sessions.insert(target_id.to_string(), sid.clone());
        Ok((cdp, sid))
    }

    /// Opens a blank tab and returns its id.
    pub async fn new_tab(&self) -> Result<String> {
        let cdp = self.get_cdp().await?;
        let created = cdp
            .send(None, "Target.createTarget", json!({ "url": "about:blank" }))
            .await?;
        Ok(created
            .get("targetId")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Missing targetId from Target.createTarget"))?
            .to_string())
    }

    pub async fn list_tabs(&self) -> Result<Vec<RemoteTab>> {
        let cdp = self.get_cdp().await?;
        let res = cdp.send(None, "Target.getTargets", json!({})).await?;
        let mut tabs = Vec::new();
        if let Some(arr) = res.get("targetInfos").and_then(Value::as_array) {
            for t in arr {
                if t.get("type").and_then(Value::as_str) != Some("page") {
                    continue;
                }
                let Some(id) = t.get("targetId").and_then(Value::as_str) else {
                    continue;
                };
                let url = t
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("about:blank")
                    .to_string();
                let title = t
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                tabs.push(RemoteTab {
                    tab_id: id.to_string(),
                    url,
                    title,
                });
            }
        }
        Ok(tabs)
    }

    async fn hydrate_origin_on_session(
        &self,
        cdp: &CdpClient,
        sid: &str,
        origin: &str,
        force: bool,
    ) -> Result<Option<HydrationInfo>> {
        // A device-bound site keeps its own storage, like its cookies.
        self.protected.reload()?;
        if self.protected.contains(origin) {
            return Ok(None);
        }
        let stored_opt = self.store.get_origin(self.vault_id.clone(), origin).await?;
        let disk_opfs = self.store.list_opfs(self.vault_id.clone(), origin).await?;
        if stored_opt.is_none() && disk_opfs.is_empty() {
            return Ok(None);
        }
        let needs_origin = stored_opt
            .as_ref()
            .is_some_and(|s| force || s.hydrated_at.is_none());
        let needs_opfs =
            !disk_opfs.is_empty() && (force || disk_opfs.iter().any(|f| f.hydrated_at.is_none()));
        if !needs_origin && !needs_opfs {
            return Ok(None);
        }

        let (ls_json, idb_json, inline_opfs_json, ls_cnt, idb_cnt) = match stored_opt.as_ref() {
            Some(s) => (
                serde_json::to_string(&s.local_storage)?,
                serde_json::to_string(&s.indexed_db)?,
                serde_json::to_string(&s.opfs)?,
                s.local_storage_count,
                s.indexed_db_count,
            ),
            None => ("{}".to_string(), "[]".to_string(), "[]".to_string(), 0, 0),
        };
        if ls_cnt == 0 && idb_cnt == 0 && disk_opfs.is_empty() && inline_opfs_json == "[]" {
            self.store
                .mark_origin_hydrated(self.vault_id.clone(), origin)
                .await?;
            return Ok(None);
        }

        let synthetic_url = format!("{origin}/__squishy_hydrate__");
        let _ = cdp.send(Some(sid), "Network.enable", json!({})).await;
        let _ = cdp
            .send(
                Some(sid),
                "Network.setBypassServiceWorker",
                json!({ "bypass": true }),
            )
            .await;

        let mut events = cdp.subscribe();
        cdp.send(
            Some(sid),
            "Fetch.enable",
            json!({
                "patterns": [{
                    "urlPattern": format!("{origin}/__squishy_hydrate__*"),
                    "requestStage": "Request"
                }]
            }),
        )
        .await?;

        let nav_fut = cdp.send(Some(sid), "Page.navigate", json!({ "url": synthetic_url }));
        let fulfill_fut = timeout(Duration::from_secs(6), async {
            let mut fulfilled = false;
            let mut loaded = false;
            while !(fulfilled && loaded) {
                match events.recv().await {
                    Ok(ev) if ev.session_id.as_deref() == Some(sid) => {
                        if ev.method == "Fetch.requestPaused"
                            && let Some(req_id) = ev.params.get("requestId").and_then(Value::as_str)
                        {
                            let _ = cdp
                                .send(
                                    Some(sid),
                                    "Fetch.fulfillRequest",
                                    json!({
                                        "requestId": req_id,
                                        "responseCode": 200,
                                        "responseHeaders": [
                                            { "name": "Content-Type", "value": "text/html; charset=utf-8" }
                                        ],
                                        "body": SYNTHETIC_HTML_B64,
                                    }),
                                )
                                .await;
                            fulfilled = true;
                        } else if fulfilled
                            && matches!(
                                ev.method.as_str(),
                                "Page.loadEventFired"
                                    | "Page.domContentEventFired"
                                    | "Page.frameStoppedLoading"
                            )
                        {
                            loaded = true;
                        }
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                }
            }
            fulfilled
        });

        let (nav_res, fulfill_res) = tokio::join!(nav_fut, fulfill_fut);
        let fulfill_result = nav_res.is_ok() && matches!(fulfill_res, Ok(true));

        if !fulfill_result {
            let _ = cdp.send(Some(sid), "Fetch.disable", json!({})).await;
            let _ = cdp
                .send(
                    Some(sid),
                    "Network.setBypassServiceWorker",
                    json!({ "bypass": false }),
                )
                .await;
            bail!(
                "Could not establish synthetic origin context for {origin} (nav_ok={}, fulfilled={:?})",
                nav_res.is_ok(),
                fulfill_res
            );
        }

        // Build combined OPFS manifest: disk-backed binary files are streamed via local Fetch interception.
        let mut opfs_entries: Vec<Value> =
            serde_json::from_str(&inline_opfs_json).unwrap_or_default();
        for (idx, file) in disk_opfs.iter().enumerate() {
            opfs_entries.push(json!({
                "path": file.path,
                "fetchUrl": format!("{origin}/__squishy_hydrate__/opfs/{idx}"),
            }));
        }
        let opfs_manifest_json =
            serde_json::to_string(&opfs_entries).unwrap_or_else(|_| "[]".into());

        let expr =
            format!("({HYDRATE_SCRIPT_TEMPLATE})({ls_json}, {idb_json}, {opfs_manifest_json})");

        // Keep serving /__squishy_hydrate__/opfs/<idx> requests while Runtime.evaluate runs.
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let serve_opfs_fut = async {
            if disk_opfs.is_empty() {
                let _ = (&mut stop_rx).await;
                return;
            }
            let prefix = format!("{origin}/__squishy_hydrate__/opfs/");
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    msg = events.recv() => {
                        match msg {
                            Ok(ev) if ev.session_id.as_deref() == Some(sid) && ev.method == "Fetch.requestPaused" => {
                                let req_id = ev.params.get("requestId").and_then(Value::as_str);
                                let req_url = ev.params.pointer("/request/url").and_then(Value::as_str);
                                if let (Some(req_id), Some(req_url)) = (req_id, req_url) {
                                    let idx = req_url.strip_prefix(&prefix).and_then(|s| s.parse::<usize>().ok());
                                    if let Some(file) = idx.and_then(|i| disk_opfs.get(i)) {
                                        let b64 = self
                                            .store
                                            .read_opfs_file(self.vault_id.clone(), origin, &file.path)
                                            .await
                                            .ok()
                                            .map(|b| base64::engine::general_purpose::STANDARD.encode(b));
                                        if let Some(body) = b64 {
                                            let _ = cdp.send(Some(sid), "Fetch.fulfillRequest", json!({
                                                "requestId": req_id,
                                                "responseCode": 200,
                                                "responseHeaders": [
                                                    { "name": "Content-Type", "value": "application/octet-stream" }
                                                ],
                                                "body": body,
                                            })).await;
                                        } else {
                                            let _ = cdp.send(Some(sid), "Fetch.fulfillRequest", json!({
                                                "requestId": req_id,
                                                "responseCode": 404,
                                                "responseHeaders": [],
                                                "body": "",
                                            })).await;
                                        }
                                    } else {
                                        let _ = cdp.send(Some(sid), "Fetch.continueRequest", json!({ "requestId": req_id })).await;
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(broadcast::error::RecvError::Lagged(_)) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        };

        let eval_fut = async {
            let res = cdp
                .send(
                    Some(sid),
                    "Runtime.evaluate",
                    json!({
                        "expression": expr,
                        "awaitPromise": true,
                        "returnByValue": true,
                    }),
                )
                .await;
            let _ = stop_tx.send(());
            res
        };

        let (eval_res, _) = tokio::join!(eval_fut, serve_opfs_fut);

        let _ = cdp.send(Some(sid), "Fetch.disable", json!({})).await;
        let _ = cdp
            .send(
                Some(sid),
                "Network.setBypassServiceWorker",
                json!({ "bypass": false }),
            )
            .await;

        let eval_res = eval_res?;
        let value = eval_res
            .pointer("/result/value")
            .cloned()
            .unwrap_or(Value::Null);
        let info = HydrationInfo {
            origin: origin.to_string(),
            local_storage_keys: value
                .get("localStorageKeys")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            indexed_db_dbs: value
                .get("indexedDbDbs")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            indexed_db_records: value
                .get("indexedDbRecords")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            opfs_files: value.get("opfsFiles").and_then(Value::as_u64).unwrap_or(0) as usize,
            errors: value
                .get("errors")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
        };
        self.store
            .mark_origin_hydrated(self.vault_id.clone(), origin)
            .await?;
        Ok(Some(info))
    }

    pub async fn open_url(
        &self,
        url: &str,
        tab_id: Option<&str>,
        force_hydrate: bool,
    ) -> Result<OpenTabResult> {
        let hydration = if force_hydrate {
            Hydration::Force
        } else {
            Hydration::Auto
        };
        self.open(url, tab_id, hydration).await
    }

    /// Opens `url` in `tab_id` without loading the identity's synced storage, for a sign-in that
    /// stays on this device.
    pub async fn open_url_device_local(&self, url: &str, tab_id: &str) -> Result<OpenTabResult> {
        self.open(url, Some(tab_id), Hydration::Skip).await
    }

    async fn open(
        &self,
        url: &str,
        tab_id: Option<&str>,
        hydration: Hydration,
    ) -> Result<OpenTabResult> {
        let origin = normalize_origin(url)
            .ok_or_else(|| anyhow!("Expected a valid http:// or https:// URL"))?;
        let target_id = match tab_id {
            Some(id) if !id.trim().is_empty() => id.to_string(),
            _ => self.new_tab().await?,
        };

        let (cdp, sid) = self.session_for_target(&target_id).await?;
        let mut hydrated = if hydration == Hydration::Skip {
            None
        } else {
            match self
                .hydrate_origin_on_session(&cdp, &sid, &origin, hydration == Hydration::Force)
                .await
            {
                Ok(info) => info,
                Err(err) => {
                    eprintln!("[Executor Browse] hydrate {origin} failed: {err:#}");
                    None
                }
            }
        };

        let mut events = cdp.subscribe();
        cdp.send(Some(&sid), "Page.navigate", json!({ "url": url }))
            .await?;

        // Wait for DOMContentLoaded (up to 5s), then give loadEventFired at most 1.2s more so SPAs stay snappy.
        let first = wait_for_event(
            &mut events,
            &sid,
            &["Page.loadEventFired", "Page.domContentEventFired"],
            Duration::from_secs(5),
        )
        .await;
        if first.as_deref() != Some("Page.loadEventFired") {
            wait_for_event(
                &mut events,
                &sid,
                &["Page.loadEventFired"],
                Duration::from_millis(1200),
            )
            .await;
        }
        tokio::time::sleep(Duration::from_millis(350)).await;

        // If the page redirected to a different origin that also has unhydrated storage, hydrate & reload once.
        if hydration != Hydration::Skip
            && let Ok(meta) = self.read_meta(&cdp, &sid).await
            && let Some(final_origin) = normalize_origin(&meta.0)
            && final_origin != origin
            && let Ok(Some(extra)) = self
                .hydrate_origin_on_session(&cdp, &sid, &final_origin, false)
                .await
        {
            hydrated = Some(extra);
            let mut events2 = cdp.subscribe();
            let _ = cdp
                .send(Some(&sid), "Page.navigate", json!({ "url": meta.0 }))
                .await;
            wait_for_event(
                &mut events2,
                &sid,
                &["Page.loadEventFired"],
                Duration::from_secs(10),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(450)).await;
        }

        let shot = self.capture_shot(&cdp, &sid, &target_id).await?;
        Ok(OpenTabResult {
            tab_id: shot.tab_id,
            url: shot.url,
            title: shot.title,
            hydrated,
            image: shot.image,
        })
    }

    /// A page tab already showing `origin` that no takeover holds.
    async fn tab_for_origin(&self, cdp: &CdpClient, origin: &str) -> Result<Option<String>> {
        Ok(page_targets(cdp)
            .await?
            .into_iter()
            .find(|(_, url)| {
                normalize_origin(url).as_deref() == Some(origin)
                    // Another fetch's or hydration's temporary document may close at any moment.
                    && !url.contains("/__squishy_")
                    && !self.takeover_active()
            })
            .map(|(id, _)| id))
    }

    /// Shows a blank document of `origin` in the tab without contacting the site.
    async fn blank_origin_document(&self, cdp: &CdpClient, sid: &str, origin: &str) -> Result<()> {
        let url = format!("{origin}{FETCH_DOCUMENT_PATH}");
        let mut events = cdp.subscribe();
        cdp.send(
            Some(sid),
            "Fetch.enable",
            json!({ "patterns": [{ "urlPattern": format!("{url}*"), "requestStage": "Request" }] }),
        )
        .await?;
        let navigate = cdp.send(Some(sid), "Page.navigate", json!({ "url": url }));
        let serve = timeout(Duration::from_secs(6), async {
            let mut fulfilled = false;
            loop {
                match events.recv().await {
                    Ok(ev) if ev.session_id.as_deref() == Some(sid) => {
                        if ev.method == "Fetch.requestPaused"
                            && let Some(id) = ev.params.get("requestId").and_then(Value::as_str)
                        {
                            fulfilled |= cdp
                                .send(
                                    Some(sid),
                                    "Fetch.fulfillRequest",
                                    json!({
                                        "requestId": id,
                                        "responseCode": 200,
                                        "responseHeaders": [
                                            { "name": "Content-Type", "value": "text/html; charset=utf-8" }
                                        ],
                                        "body": SYNTHETIC_HTML_B64,
                                    }),
                                )
                                .await
                                .is_ok();
                        } else if fulfilled
                            && matches!(
                                ev.method.as_str(),
                                "Page.loadEventFired" | "Page.domContentEventFired"
                            )
                        {
                            return true;
                        }
                    }
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return false,
                }
            }
        });
        let (navigated, served) = tokio::join!(navigate, serve);
        let _ = cdp.send(Some(sid), "Fetch.disable", json!({})).await;
        let navigated = navigated?;
        if let Some(error) = navigated.get("errorText").and_then(Value::as_str) {
            bail!("Could not open a {origin} document in Chromium: {error}");
        }
        ensure!(
            matches!(served, Ok(true)),
            "Timed out opening a {origin} document in Chromium"
        );
        Ok(())
    }

    /// Runs an HTTP request inside Chromium from a document of the URL's origin: an open tab of
    /// that origin, or a temporary blank one. Chromium sends its own cookies and handles
    /// device-bound sessions, deferring the request while it refreshes an expired bound cookie
    /// with this device's key. Redirects are not followed (`status` 0, `responseType`
    /// `opaqueredirect`).
    pub async fn browser_fetch(
        &self,
        url: &str,
        method: &str,
        headers: &Map<String, Value>,
        body: Option<&str>,
    ) -> Result<Value> {
        ensure!(valid_http_url(url), bad_request("Expected an http(s) URL"));
        let url = url.trim();
        let origin = normalize_origin(url).ok_or_else(|| bad_request("Expected an http(s) URL"))?;
        let method = method.trim().to_ascii_uppercase();
        ensure!(valid_method(&method), bad_request("Invalid HTTP method"));
        let mut sent = Map::new();
        for (name, value) in headers {
            ensure!(
                !name.eq_ignore_ascii_case("cookie"),
                bad_request("Cookies come from the browser; do not pass a Cookie header")
            );
            if let Some(value) = value.as_str() {
                sent.insert(name.clone(), json!(value));
            }
        }
        let mut init = json!({ "method": method, "headers": sent });
        if let Some(body) = body {
            init["body"] = json!(body);
        }

        // Detached, so a caller that gives up mid-request cannot leave a temporary tab open or
        // a tab's service workers bypassed.
        let (this, url) = (self.clone(), url.to_string());
        let access = self.tool_access()?;
        let mut value = tokio::spawn(async move {
            let _access = access;
            this.fetch_from_origin(&origin, &url, &init).await
        })
        .await
        .context("Browser fetch stopped")??;
        value["via"] = json!("browser");
        let _ = self.sync_back_cookies().await;
        Ok(value)
    }

    /// Runs the request in an open tab of `origin`, else (or if that tab has left the origin) in
    /// a temporary one.
    async fn fetch_from_origin(&self, origin: &str, url: &str, init: &Value) -> Result<Value> {
        let cdp = self.get_cdp().await?;
        if let Some(tab) = self.tab_for_origin(&cdp, origin).await?
            && let Some(value) = self.fetch_in_tab(&tab, false, origin, url, init).await?
        {
            return Ok(value);
        }
        let tab = self.new_tab().await?;
        let result = self.fetch_in_tab(&tab, true, origin, url, init).await;
        let _ = self.close_tab(&tab).await;
        result?.with_context(|| format!("Could not open a {origin} document in Chromium"))
    }

    async fn fetch_in_tab(
        &self,
        tab: &str,
        temporary: bool,
        origin: &str,
        url: &str,
        init: &Value,
    ) -> Result<Option<Value>> {
        let (cdp, sid) = self.session_for_target(tab).await?;
        // A direct request: no service worker answers it.
        let _ = cdp
            .send(
                Some(&sid),
                "Network.setBypassServiceWorker",
                json!({ "bypass": true }),
            )
            .await;
        let result = async {
            if temporary {
                self.blank_origin_document(&cdp, &sid, origin).await?;
            }
            // An isolated world keeps page scripts that wrap `fetch` out of the request.
            let tree = cdp.send(Some(&sid), "Page.getFrameTree", json!({})).await?;
            let frame = tree
                .pointer("/frameTree/frame/id")
                .and_then(Value::as_str)
                .context("Missing main frame")?;
            let world = cdp
                .send(
                    Some(&sid),
                    "Page.createIsolatedWorld",
                    json!({ "frameId": frame, "worldName": "squishy-fetch" }),
                )
                .await?;
            let context = world
                .get("executionContextId")
                .and_then(Value::as_i64)
                .context("Missing isolated world")?;
            let expression = format!(
                "({BROWSER_FETCH_SCRIPT})({}, {}, {BODY_LIMIT}, {})",
                serde_json::to_string(url)?,
                serde_json::to_string(init)?,
                serde_json::to_string(origin)?,
            );
            let res = cdp
                .send(
                    Some(&sid),
                    "Runtime.evaluate",
                    json!({
                        "expression": expression,
                        "contextId": context,
                        "awaitPromise": true,
                        "returnByValue": true,
                    }),
                )
                .await?;
            if let Some(exc) = res.get("exceptionDetails") {
                let msg = exc
                    .pointer("/exception/description")
                    .or_else(|| exc.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("JS exception");
                bail!("Browser fetch failed: {msg}");
            }
            let value = res
                .pointer("/result/value")
                .filter(|v| v.is_object())
                .cloned()
                .context("Browser fetch returned no response")?;
            Ok((value.get("originMismatch").is_none()).then_some(value))
        }
        .await;
        if !temporary {
            let _ = cdp
                .send(
                    Some(&sid),
                    "Network.setBypassServiceWorker",
                    json!({ "bypass": false }),
                )
                .await;
        }
        result
    }

    /// Streams `tab_id` as JPEG frames for a live view. Subscribe-then-start means the first
    /// frame is never missed.
    pub async fn start_screencast(&self, tab_id: &str) -> Result<(Screencast, ScreencastFrames)> {
        let (cdp, sid) = self.session_for_target(tab_id).await?;
        let events = cdp.subscribe();
        let cast = Screencast { cdp, sid };
        cast.restart().await?;
        Ok((cast.clone(), ScreencastFrames { cast, events }))
    }

    /// Stops `tab_id`'s screencast if Chromium is running. Never launches it.
    pub async fn stop_screencast(&self, tab_id: &str) {
        let cast = {
            let guard = self.state.lock().await;
            guard.as_ref().and_then(|running| {
                running.sessions.get(tab_id).map(|sid| Screencast {
                    cdp: running.cdp.clone(),
                    sid: sid.clone(),
                })
            })
        };
        if let Some(cast) = cast {
            cast.stop().await;
        }
    }

    async fn read_meta(&self, cdp: &CdpClient, sid: &str) -> Result<(String, String)> {
        let res = cdp
            .send(
                Some(sid),
                "Runtime.evaluate",
                json!({
                    "expression": "({ url: location.href, title: document.title })",
                    "returnByValue": true,
                }),
            )
            .await?;
        let val = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
        let url = val
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let title = val
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok((url, title))
    }

    async fn capture_shot(
        &self,
        cdp: &CdpClient,
        sid: &str,
        tab_id: &str,
    ) -> Result<TabScreenshot> {
        let (url, title) = self
            .read_meta(cdp, sid)
            .await
            .unwrap_or_else(|_| (String::new(), String::new()));
        let shot = cdp
            .send(
                Some(sid),
                "Page.captureScreenshot",
                json!({ "format": "png" }),
            )
            .await?;
        let image = shot
            .get("data")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(TabScreenshot {
            tab_id: tab_id.to_string(),
            url,
            title,
            image,
        })
    }

    pub async fn screenshot(&self, tab_id: &str) -> Result<TabScreenshot> {
        let (cdp, sid) = self.session_for_target(tab_id).await?;
        self.capture_shot(&cdp, &sid, tab_id).await
    }

    pub async fn snapshot(&self, tab_id: &str) -> Result<Value> {
        let first = NEXT_REF.fetch_add(SNAPSHOT_LIMIT, Ordering::Relaxed);
        let expression = format!("{SNAPSHOT_SCRIPT}({first}, {SNAPSHOT_LIMIT})");
        let mut val = self.evaluate(tab_id, &expression, true).await?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("tabId".to_string(), Value::String(tab_id.to_string()));
        }
        Ok(val)
    }

    pub async fn eval(&self, tab_id: &str, expression: &str) -> Result<Value> {
        self.evaluate(tab_id, expression, false).await
    }

    async fn evaluate(&self, tab_id: &str, expression: &str, isolated: bool) -> Result<Value> {
        let (cdp, sid) = self.session_for_target(tab_id).await?;
        let mut params = json!({
            "expression": expression,
            "awaitPromise": true,
            "returnByValue": true,
        });
        if isolated {
            // Chromium reuses this named world for the lifetime of the document.
            // Page scripts cannot read or replace the snapshot's element handles.
            let tree = cdp.send(Some(&sid), "Page.getFrameTree", json!({})).await?;
            let frame = tree
                .pointer("/frameTree/frame/id")
                .context("Missing main frame")?;
            let world = cdp
                .send(
                    Some(&sid),
                    "Page.createIsolatedWorld",
                    json!({
                        "frameId": frame, "worldName": "executor-browse-snapshot"
                    }),
                )
                .await?;
            params["contextId"] = world
                .get("executionContextId")
                .context("Missing snapshot context")?
                .clone();
        }
        let res = cdp.send(Some(&sid), "Runtime.evaluate", params).await?;
        if let Some(exc) = res.get("exceptionDetails") {
            let msg = exc
                .pointer("/exception/description")
                .or_else(|| exc.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("JS exception");
            bail!("{msg}");
        }
        Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    async fn with_control(&self, tab_id: &str, selector: &str, body: &str) -> Result<Value> {
        let is_ref = selector.starts_with("@e");
        let key = serde_json::to_string(selector)?;
        let lookup = if is_ref {
            format!("globalThis.snapshotRefs?.get({key})")
        } else {
            format!("document.querySelector({key})")
        };
        let js = format!(
            "(() => {{ const el = {lookup}; if (!el?.isConnected || el.ownerDocument !== document) return null; {body} }})()"
        );
        let value = self.evaluate(tab_id, &js, is_ref).await?;
        if value.is_null() {
            let msg = if is_ref {
                "Unknown or stale element ref. Take a new snapshot of this tab."
            } else {
                "Selector not found"
            };
            bail!(crate::sync::bad_request(msg));
        }
        Ok(value)
    }

    pub async fn click(&self, tab_id: &str, req: ClickRequest) -> Result<TabScreenshot> {
        let (cdp, sid) = self.session_for_target(tab_id).await?;
        let selector = req.selector.as_deref().filter(|s| !s.trim().is_empty());
        let (x, y) = if let Some(selector) = selector {
            let point = self
                .with_control(
                    tab_id,
                    selector,
                    r#"
                el.scrollIntoView({block:'center', inline:'center', behavior:'instant'});
                for (const rect of el.getClientRects()) {
                    const left = Math.max(0, rect.left), right = Math.min(innerWidth, rect.right);
                    const top = Math.max(0, rect.top), bottom = Math.min(innerHeight, rect.bottom);
                    if (right <= left || bottom <= top) continue;
                    const x = (left + right) / 2, y = (top + bottom) / 2;
                    if (el.contains(document.elementFromPoint(x, y))) return [x, y];
                }
                throw new Error('Element is hidden or covered');
            "#,
                )
                .await?;
            serde_json::from_value::<(f64, f64)>(point)?
        } else if let (Some(x), Some(y)) = (req.x, req.y) {
            (x, y)
        } else {
            bail!("Provide either selector or (x, y)");
        };
        cdp.send(
            Some(&sid),
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseMoved", "x": x, "y": y }),
        )
        .await?;
        if let Some(selector) = selector {
            let hit = format!("return el.contains(document.elementFromPoint({x}, {y}));");
            if self.with_control(tab_id, selector, &hit).await? != true {
                bail!("Element is hidden or covered after hovering");
            }
        }
        for kind in ["mousePressed", "mouseReleased"] {
            cdp.send(
                Some(&sid),
                "Input.dispatchMouseEvent",
                json!({ "type": kind, "x": x, "y": y, "button": "left", "clickCount": 1 }),
            )
            .await?;
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
        self.capture_shot(&cdp, &sid, tab_id).await
    }

    pub async fn type_text(&self, tab_id: &str, req: TypeRequest) -> Result<TabScreenshot> {
        let (cdp, sid) = self.session_for_target(tab_id).await?;
        if let Some(selector) = req.selector.as_deref().filter(|s| !s.trim().is_empty()) {
            let focused = self
                .with_control(
                    tab_id,
                    selector,
                    "el.focus(); return document.activeElement === el && el.isConnected;",
                )
                .await?;
            if focused != true {
                bail!(crate::sync::bad_request(
                    "Selected element did not receive focus"
                ));
            }
        }
        if !req.text.is_empty() {
            cdp.send(Some(&sid), "Input.insertText", json!({ "text": req.text }))
                .await?;
        }
        if req.enter {
            for kind in ["keyDown", "keyUp"] {
                cdp.send(
                    Some(&sid),
                    "Input.dispatchKeyEvent",
                    json!({
                        "type": kind,
                        "key": "Enter",
                        "code": "Enter",
                        "windowsVirtualKeyCode": 13,
                        "nativeVirtualKeyCode": 13,
                    }),
                )
                .await?;
            }
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
        self.capture_shot(&cdp, &sid, tab_id).await
    }

    pub async fn close_tab(&self, tab_id: &str) -> Result<()> {
        let mut guard = self.state.lock().await;
        if let Some(running) = guard.as_mut() {
            running.sessions.remove(tab_id);
            let _ = running
                .cdp
                .send(None, "Target.closeTarget", json!({ "targetId": tab_id }))
                .await;
        }
        Ok(())
    }

    pub async fn press(&self, tab_id: &str, key: &str) -> Result<TabScreenshot> {
        let (cdp, sid) = self.session_for_target(tab_id).await?;
        let (key_name, code, vk, text) = key_info(key)?;
        let mut down = json!({
            "type": if text.is_some() { "keyDown" } else { "rawKeyDown" },
            "key": key_name,
            "code": code,
            "windowsVirtualKeyCode": vk,
            "nativeVirtualKeyCode": vk,
        });
        if let Some(t) = &text {
            down["text"] = json!(t);
            down["unmodifiedText"] = json!(t);
        }
        cdp.send(Some(&sid), "Input.dispatchKeyEvent", down).await?;
        cdp.send(
            Some(&sid),
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyUp",
                "key": key_name,
                "code": code,
                "windowsVirtualKeyCode": vk,
                "nativeVirtualKeyCode": vk,
            }),
        )
        .await?;
        tokio::time::sleep(Duration::from_millis(350)).await;
        self.capture_shot(&cdp, &sid, tab_id).await
    }

    pub async fn navigate(&self, tab_id: &str, url: &str) -> Result<TabScreenshot> {
        if !crate::sync::valid_http_url(url) {
            bail!("Expected a valid http:// or https:// URL");
        }
        let (cdp, sid) = self.session_for_target(tab_id).await?;
        let mut events = cdp.subscribe();
        cdp.send(Some(&sid), "Page.navigate", json!({ "url": url }))
            .await?;
        wait_for_event(
            &mut events,
            &sid,
            &["Page.loadEventFired", "Page.domContentEventFired"],
            Duration::from_secs(8),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(350)).await;
        self.capture_shot(&cdp, &sid, tab_id).await
    }

    pub async fn scroll(
        &self,
        tab_id: &str,
        x: f64,
        y: f64,
        delta_x: f64,
        delta_y: f64,
    ) -> Result<TabScreenshot> {
        let (cdp, sid) = self.session_for_target(tab_id).await?;
        cdp.send(
            Some(&sid),
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseWheel", "x": x, "y": y, "deltaX": delta_x, "deltaY": delta_y }),
        )
        .await?;
        tokio::time::sleep(Duration::from_millis(350)).await;
        self.capture_shot(&cdp, &sid, tab_id).await
    }
}

/// `(key, code, virtual key code, text)` for a named key or a single printable character.
fn key_info(key: &str) -> Result<(String, String, i64, Option<String>)> {
    let named: &[(&str, &str, i64, Option<&str>)] = &[
        ("Enter", "Enter", 13, Some("\r")),
        ("Tab", "Tab", 9, None),
        ("Escape", "Escape", 27, None),
        ("Backspace", "Backspace", 8, None),
        ("Delete", "Delete", 46, None),
        ("ArrowUp", "ArrowUp", 38, None),
        ("ArrowDown", "ArrowDown", 40, None),
        ("ArrowLeft", "ArrowLeft", 37, None),
        ("ArrowRight", "ArrowRight", 39, None),
        ("Home", "Home", 36, None),
        ("End", "End", 35, None),
        ("PageUp", "PageUp", 33, None),
        ("PageDown", "PageDown", 34, None),
        ("Space", "Space", 32, Some(" ")),
    ];
    if let Some((k, code, vk, text)) = named.iter().find(|(k, ..)| k.eq_ignore_ascii_case(key)) {
        let key_name = if *k == "Space" { " " } else { k };
        return Ok((
            key_name.to_string(),
            code.to_string(),
            *vk,
            text.map(ToOwned::to_owned),
        ));
    }
    let mut chars = key.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => {
            let upper = c.to_ascii_uppercase();
            let code = if c.is_ascii_alphabetic() {
                format!("Key{upper}")
            } else if c.is_ascii_digit() {
                format!("Digit{c}")
            } else {
                String::new()
            };
            Ok((c.to_string(), code, upper as i64, Some(c.to_string())))
        }
        _ => bail!(
            "Unsupported key '{key}' (use a single character or Enter, Tab, Escape, Backspace, Delete, Arrow*, Home, End, PageUp, PageDown, Space)"
        ),
    }
}

pub(crate) trait BrowserObserver: Send + Sync {
    fn sites_changed(&self, vault: &str);
    fn takeover_ended(&self, takeover: &Takeover);
}

type BrowserObserverRef = Arc<std::sync::OnceLock<std::sync::Weak<dyn BrowserObserver>>>;

/// Owns one isolated headless/headed Chromium per vault, created lazily.
#[derive(Clone)]
pub struct BrowserManager {
    observer: BrowserObserverRef,
    data_dir: PathBuf,
    store: SyncStore,
    headed: bool,
    launch_env: Arc<LaunchEnv>,
    vaults: Arc<std::sync::Mutex<HashMap<String, VaultBrowser>>>,
    /// Live sign-in takeovers by id. In memory only: a restart ends them.
    takeovers: Arc<std::sync::Mutex<HashMap<String, ActiveTakeover>>>,
}

impl BrowserManager {
    pub fn new(data_dir: &Path, store: SyncStore, headed: bool) -> Self {
        let mgr = Self {
            observer: Arc::default(),
            data_dir: data_dir.to_path_buf(),
            store,
            headed,
            launch_env: Arc::new(LaunchEnv::from_env()),
            vaults: Arc::new(std::sync::Mutex::new(HashMap::new())),
            takeovers: Arc::default(),
        };
        // Push cookie changes from peers and live browser clients into running vault browsers.
        let bg = mgr.clone();
        tokio::spawn(async move {
            let mut rx = bg.store.subscribe_events();
            loop {
                match rx.recv().await {
                    Ok(StoreEvent::BundleApplied {
                        vault_id,
                        source: Source::Remote { .. } | Source::Client { .. },
                        cookie_upserts,
                        cookie_deletes,
                        ..
                    }) => {
                        let Some(vb) = bg.existing(&vault_id) else {
                            continue;
                        };
                        if vb.is_running().await
                            && (!cookie_upserts.is_empty() || !cookie_deletes.is_empty())
                        {
                            let _ = vb
                                .apply_cookie_delta(&cookie_upserts, &cookie_deletes)
                                .await;
                        }
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                }
            }
        });
        mgr
    }

    pub(crate) fn observe(&self, observer: Arc<dyn BrowserObserver>) {
        let _ = self.observer.set(Arc::downgrade(&observer));
    }

    fn notify_ended(&self, takeover: &Takeover) {
        if let Some(observer) = self.observer.get().and_then(std::sync::Weak::upgrade) {
            observer.takeover_ended(takeover);
        }
    }

    pub fn headed(&self) -> bool {
        self.headed
    }

    fn existing(&self, vault_id: &str) -> Option<VaultBrowser> {
        self.vaults
            .lock()
            .expect("browser map")
            .get(vault_id)
            .cloned()
    }

    /// The isolated browser for `vault_id` (not launched until first use).
    pub fn vault(&self, vault_id: &str) -> VaultBrowser {
        self.vaults
            .lock()
            .expect("browser map")
            .entry(vault_id.to_string())
            .or_insert_with(|| {
                let mut vb = VaultBrowser::new(
                    &self.data_dir,
                    vault_id,
                    self.store.clone(),
                    self.headed,
                    self.launch_env.clone(),
                );
                vb.protected.observer = Some((vault_id.into(), self.observer.clone()));
                vb
            })
            .clone()
    }

    /// Lazy launch still reports profiles with previously saved protections in status and doctor.
    pub(crate) fn load_protected_profile(&self, vault_id: &str) {
        if self.existing(vault_id).is_none() {
            let path = self
                .data_dir
                .join("profiles")
                .join(vault_id)
                .join(PROTECTED_SITES_FILE);
            if !matches!(path.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                self.vault(vault_id);
            }
        }
    }

    /// This device's DBSC support, without any identity's sites.
    pub fn dbsc_capability(&self) -> DbscCapabilityStatus {
        self.launch_env.dbsc_status(Vec::new())
    }

    /// Starts a sign-in to `url` that stays on this device: the site is protected, Chromium's
    /// old cookies for it are expired, and a tab without synced storage opens, held for the live
    /// view until [`finish_takeover`](Self::finish_takeover). While it lasts, agents wait for the
    /// identity's whole browser. A takeover that lapses is finished for the person.
    pub async fn start_takeover(&self, vault_id: &str, url: &str) -> Result<StartedTakeover> {
        self.request_takeover(vault_id, url, None).await
    }

    pub(crate) async fn request_takeover(
        &self,
        vault_id: &str,
        url: &str,
        reason: Option<String>,
    ) -> Result<StartedTakeover> {
        ensure!(
            valid_http_url(url),
            bad_request("Expected a valid http:// or https:// URL")
        );
        let site = normalize_origin(url)
            .and_then(|origin| site_key(&origin))
            .ok_or_else(|| bad_request("Expected a URL with a site"))?;
        let vb = self.vault(vault_id);
        let hold = vb.access.clone().try_write_owned().map_err(|_| {
            http_err(
                axum::http::StatusCode::LOCKED,
                "This browser is already in use. Finish the current command or sign-in first.",
            )
        })?;
        vb.protected.reload()?;
        let newly_protected = !vb.protected.contains(&site);
        vb.protect_site(&site, "login", "manual", None)?;
        let id = uuid::Uuid::new_v4().to_string();
        let expires_at = now_ms() + TAKEOVER_TTL_MS;
        let opened = async {
            vb.ensure_started().await?;
            vb.clear_site_cookies(&site).await?;
            let cookies_before = vb.cookie_fingerprints().await?;
            let tab_id = vb.new_tab().await?;
            match vb.open_url_device_local(url, &tab_id).await {
                Ok(tab) => Ok((tab_id, tab, cookies_before)),
                Err(err) => {
                    let _ = vb.close_tab(&tab_id).await;
                    Err(err)
                }
            }
        }
        .await;
        let (tab_id, tab, cookies_before) = match opened {
            Ok(opened) => opened,
            Err(err) => {
                // A sign-in that never started protects nothing.
                if newly_protected && let Err(undo) = vb.unprotect_site(&site) {
                    eprintln!("[Executor Browse] could not unprotect {site}: {undo:#}");
                }
                return Err(err);
            }
        };
        let token = crate::crypto::random_token("sq_takeover_");
        let takeover = Takeover {
            id,
            token: token.as_str().into(),
            url: url.into(),
            reason,
            vault_id: vault_id.to_string(),
            tab_id,
            site_key: site,
            expires_at,
            cookies_before: Arc::new(cookies_before),
        };
        self.takeovers.lock().expect("takeovers").insert(
            takeover.id.clone(),
            ActiveTakeover {
                takeover: takeover.clone(),
                hold,
            },
        );
        let mgr = self.clone();
        let lapsed = takeover.id.clone();
        tokio::spawn(async move {
            let wait = u64::try_from(expires_at - now_ms()).unwrap_or(0);
            tokio::time::sleep(Duration::from_millis(wait)).await;
            let _ = mgr.finish_takeover(&lapsed).await;
        });
        Ok(StartedTakeover {
            takeover,
            token,
            tab,
        })
    }

    pub(crate) fn active_takeovers(&self) -> Vec<Takeover> {
        let now = now_ms();
        self.takeovers
            .lock()
            .expect("takeovers")
            .values()
            .filter(|entry| entry.takeover.expires_at > now)
            .map(|entry| entry.takeover.clone())
            .collect()
    }

    /// The live takeover `id`, if it has not finished or lapsed.
    pub fn takeover(&self, id: &str) -> Option<Takeover> {
        let now = now_ms();
        self.takeovers
            .lock()
            .expect("takeovers")
            .get(id)
            .map(|entry| &entry.takeover)
            .filter(|t| t.expires_at > now)
            .cloned()
    }

    /// Hands the browser back to agents. Every site the sign-in set cookies for is protected
    /// first, so its session stays on this device; the signed-in tab stays open. `None` if the
    /// takeover already finished.
    pub async fn finish_takeover(&self, id: &str) -> Option<FinishedTakeover> {
        let ActiveTakeover { takeover, hold } =
            self.takeovers.lock().expect("takeovers").remove(id)?;
        let vb = self.existing(&takeover.vault_id)?;
        vb.stop_screencast(&takeover.tab_id).await;
        let protected_sites = match vb.protect_takeover_sites(&takeover.cookies_before).await {
            Ok(sites) => sites,
            Err(err) => {
                let reason = format!("{err:#}");
                eprintln!(
                    "[Executor Browse] could not protect the sites sign-in to {} touched: {reason}",
                    takeover.site_key
                );
                if takeover.expires_at > now_ms() {
                    // Preserve the lock and the initial snapshot for a manual retry before expiry.
                    self.takeovers.lock().expect("takeovers").insert(
                        takeover.id.clone(),
                        ActiveTakeover {
                            takeover: takeover.clone(),
                            hold,
                        },
                    );
                } else {
                    // Timed-out auto-finish: fail closed on cookie export, then release the browser lock
                    // so the identity does not stay stuck on 423 until daemon restart.
                    vb.protected.mark_damaged(format!(
                        "Could not protect sites after timed-out sign-in to {}: {reason}",
                        takeover.site_key
                    ));
                    drop(hold);
                    self.notify_ended(&takeover);
                }
                return Some(FinishedTakeover {
                    takeover,
                    protected_sites: Vec::new(),
                    error: Some(reason),
                });
            }
        };
        drop(hold);
        self.notify_ended(&takeover);
        let _ = vb.sync_back_cookies().await;
        Some(FinishedTakeover {
            takeover,
            protected_sites,
            error: None,
        })
    }

    /// Registers a takeover of `tab_id` without a browser, for tests of the live view.
    #[cfg(test)]
    pub(crate) fn insert_test_takeover(&self, vault_id: &str, tab_id: &str) -> (Takeover, String) {
        let token = crate::crypto::random_token("sq_takeover_");
        let expires_at = now_ms() + TAKEOVER_TTL_MS;
        let takeover = Takeover {
            id: uuid::Uuid::new_v4().to_string(),
            token: token.as_str().into(),
            url: "https://vault.test/".into(),
            reason: None,
            vault_id: vault_id.to_string(),
            tab_id: tab_id.to_string(),
            site_key: "vault.test".to_string(),
            expires_at,
            cookies_before: Arc::default(),
        };
        let hold = self.vault(vault_id).access.try_write_owned().unwrap();
        self.takeovers.lock().expect("takeovers").insert(
            takeover.id.clone(),
            ActiveTakeover {
                takeover: takeover.clone(),
                hold,
            },
        );
        (takeover, token)
    }

    /// Finishes every takeover of `vault_id` (all with `None`).
    async fn finish_takeovers(&self, vault_id: Option<&str>) {
        let ids: Vec<String> = self
            .takeovers
            .lock()
            .expect("takeovers")
            .values()
            .filter(|t| vault_id.is_none_or(|v| t.takeover.vault_id == v))
            .map(|t| t.takeover.id.clone())
            .collect();
        for id in ids {
            let _ = self.finish_takeover(&id).await;
        }
    }

    pub async fn statuses(&self) -> Vec<BrowserStatus> {
        let all: Vec<VaultBrowser> = self
            .vaults
            .lock()
            .expect("browser map")
            .values()
            .cloned()
            .collect();
        let mut out = Vec::with_capacity(all.len());
        for vb in all {
            out.push(vb.status().await);
        }
        out.sort_by(|a, b| a.vault_id.cmp(&b.vault_id));
        out
    }

    /// Shuts down a deleted vault's browser and removes its profile from disk.
    pub async fn drop_vault(&self, vault_id: &str) -> Result<()> {
        // Its takeovers end with it. Nothing of a deleted identity needs protecting.
        self.takeovers
            .lock()
            .expect("takeovers")
            .retain(|_, t| t.takeover.vault_id != vault_id);
        let removed = self.vaults.lock().expect("browser map").remove(vault_id);
        if let Some(vb) = removed {
            vb.shutdown().await;
        }
        let dir = self.data_dir.join("profiles").join(vault_id);
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn shutdown(&self) {
        // Protects what live sign-ins touched; a restart ends them anyway.
        self.finish_takeovers(None).await;
        let all: Vec<VaultBrowser> = self
            .vaults
            .lock()
            .expect("browser map")
            .values()
            .cloned()
            .collect();
        for vb in all {
            vb.shutdown().await;
        }
    }
}

pub fn decode_png_b64(b64: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .context("Invalid base64 PNG")
}

#[cfg(all(test, target_os = "linux"))]
mod linux_launch_tests {
    use super::*;

    #[test]
    fn packaged_browsers_precede_the_playwright_cache_unless_overridden() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cache = root.path().join("ms-playwright");
        let browser = cache.join("chromium-1259/chrome-linux64/chrome");
        let package = root.path().join("installed");
        let custom = root.path().join("custom");
        std::fs::create_dir_all(browser.parent().unwrap())?;
        for path in [&browser, &package, &custom] {
            std::fs::write(path, [])?;
        }
        let installed = &[package.to_str().unwrap()];
        assert_eq!(
            find_chromium(Some(custom.clone()), installed, Some(cache.clone()))?,
            custom
        );
        assert_eq!(
            find_chromium(None, installed, Some(cache.clone()))?,
            package
        );
        std::fs::remove_file(&package)?;
        assert_eq!(find_chromium(None, installed, Some(cache.clone()))?, browser);
        std::fs::remove_file(&browser)?;
        let arm64 = cache.join("chromium-1259/chrome-linux-arm64/chrome");
        std::fs::create_dir_all(arm64.parent().unwrap())?;
        std::fs::write(&arm64, [])?;
        assert_eq!(find_chromium(None, installed, Some(cache))?, arm64);
        Ok(())
    }

    #[test]
    fn agent_browsers_keep_sandboxing_and_leave_the_companion_to_sq() {
        for headed in [false, true] {
            let env = LaunchEnv {
                mock_keychain: true,
                ..LaunchEnv::default()
            };
            let cmd = chromium_command(Path::new("chrome"), Path::new("/profile"), headed, &env);
            let args: Vec<_> = cmd
                .as_std()
                .get_args()
                .map(|a| a.to_str().unwrap())
                .collect();
            assert!(!args.iter().any(|arg| arg.contains("sandbox")), "{args:?}");
            assert!(args.contains(&"--squishy-no-sidecar"));
            assert!(args.contains(&"--executor-disable-agent-server"));
            assert_eq!(args.contains(&"--headless=new"), !headed);
            assert!(args.contains(&"--use-mock-keychain"));
            assert!(!args.iter().any(|arg| arg.contains("DeviceBoundSessions")));
        }
    }

    #[test]
    fn agent_browsers_disable_chrome_signin_reconciliation() {
        for headed in [false, true] {
            let cmd = chromium_command(
                Path::new("chrome"),
                Path::new("/profile"),
                headed,
                &LaunchEnv::default(),
            );
            let args: Vec<_> = cmd
                .as_std()
                .get_args()
                .map(|a| a.to_str().unwrap())
                .collect();
            assert!(
                args.contains(&"--allow-browser-signin=false"),
                "headed={headed}: {args:?}"
            );
        }
    }

    #[test]
    fn extra_args_keep_switch_values_with_spaces_together() {
        assert_eq!(
            split_extra_args(
                "--ignore-certificate-errors-spki-list=abc= --host-resolver-rules=MAP *.test 127.0.0.1"
            ),
            [
                "--ignore-certificate-errors-spki-list=abc=",
                "--host-resolver-rules=MAP *.test 127.0.0.1"
            ]
        );
        assert_eq!(
            split_extra_args("  --a=\"x  y\" --b='q' \n--c  "),
            ["--a=x  y", "--b=q", "--c"]
        );
        assert!(split_extra_args("   ").is_empty());
    }

    #[test]
    fn dbsc_test_options_add_chromium_flags_before_the_profile() {
        let env = LaunchEnv {
            dbsc_software_keys: true,
            no_sandbox: true,
            mock_keychain: false,
            extra_args: vec![
                "--ignore-certificate-errors-spki-list=abc".into(),
                "--host-resolver-rules=MAP *.test 127.0.0.1".into(),
            ],
        };
        let cmd = chromium_command(Path::new("chrome"), Path::new("/profile"), false, &env);
        let args: Vec<_> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_str().unwrap())
            .collect();
        assert!(args.contains(&DBSC_SOFTWARE_KEY_FEATURES), "{args:?}");
        assert!(
            DBSC_SOFTWARE_KEY_FEATURES
                .contains("EnableBoundSessionCredentialsSoftwareKeysForManualTesting")
        );
        assert!(args.contains(&"--no-sandbox"));
        assert!(!args.contains(&"--use-mock-keychain"));
        let extra = args
            .iter()
            .position(|a| *a == "--host-resolver-rules=MAP *.test 127.0.0.1")
            .unwrap();
        assert_eq!(args[extra - 1], "--ignore-certificate-errors-spki-list=abc");
        assert_eq!(
            &args[args.len() - 2..],
            ["--user-data-dir=/profile", "about:blank"]
        );
    }

    async fn startup(stderr: &str) -> Result<String> {
        read_devtools_url(&mut stderr.as_bytes().lines()).await
    }

    #[tokio::test]
    async fn sandbox_failures_give_install_guidance_without_exposing_browser_output() {
        for reason in [
            "FATAL:zygote_host_impl_linux.cc:145] No usable sandbox!",
            "FATAL:setuid_sandbox_host.cc:172] The SUID sandbox helper binary was found, but is not configured correctly.",
            "FATAL:sandbox/linux/services/credentials.cc:131] Check failed: Permission denied (13)",
            "Failed to move to new namespace: Operation not permitted",
        ] {
            let err = startup(&format!("private profile path\n{reason}\nCrash report\n"))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("sandbox") && err.contains("SQ_CHROME"),
                "{err}"
            );
            assert!(!err.contains("private") && !err.contains(reason));
        }
    }

    #[tokio::test]
    async fn root_error_identifies_the_user_requirement() {
        let err = startup("Running as root without --no-sandbox is not supported.")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("non-root"), "{err}");
        assert!(!err.contains("--no-sandbox"));
    }

    #[tokio::test]
    async fn other_launch_failures_stay_private_and_warnings_do_not_block_startup() {
        let err = startup("private profile path: Permission denied (13)")
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "Chromium exited before printing DevTools URL"
        );
        let ws = "ws://127.0.0.1:3333/devtools/browser/test";
        let output = format!("WARNING: sandbox initialization\nDevTools listening on {ws}\n");
        assert_eq!(startup(&output).await.unwrap(), ws);
    }
}

#[cfg(test)]
mod sync_back_tests {
    use super::*;

    /// A sync-back with no device-bound sites.
    fn plan_sync_back(
        browser: Vec<SyncedCookie>,
        vault: &[SyncedCookie],
        baseline: &CookieBaseline,
    ) -> SyncBackPlan {
        super::plan_sync_back(browser, vault, baseline, &BTreeSet::new())
    }

    fn cookie(domain: &str, name: &str, value: &str) -> SyncedCookie {
        SyncedCookie {
            name: name.into(),
            value: value.into(),
            domain: domain.into(),
            path: "/".into(),
            secure: false,
            http_only: false,
            host_only: !domain.starts_with('.'),
            same_site: "lax".into(),
            expiration_date: None,
            session: true,
            store_id: "0".into(),
            partition_key: None,
        }
    }

    /// The baseline right after a reconciliation in which Chromium accepted the whole vault.
    fn agreed(cookies: &[SyncedCookie]) -> CookieBaseline {
        baseline(cookies, cookies)
    }

    /// The baseline after Chromium was reset to `vault` but ended up holding `browser`.
    fn baseline(vault: &[SyncedCookie], browser: &[SyncedCookie]) -> CookieBaseline {
        let vault = by_site(vault.iter().cloned());
        let browser = by_site(browser.iter().cloned());
        vault
            .keys()
            .chain(browser.keys())
            .map(|site| {
                let entry = SiteBaseline {
                    vault: vault.get(site).cloned().unwrap_or_default(),
                    browser: browser.get(site).cloned().unwrap_or_default(),
                };
                (site.clone(), entry)
            })
            .collect()
    }

    fn deleted(plan: &SyncBackPlan) -> Vec<(String, String)> {
        plan.deletes
            .iter()
            .map(|d| (d.domain_bare(), d.name.clone()))
            .collect()
    }

    fn stale(sites: &[&str]) -> BTreeSet<String> {
        sites.iter().map(|s| s.to_string()).collect()
    }

    /// The vault after committing `plan` on top of `vault`.
    fn committed(vault: &[SyncedCookie], plan: &SyncBackPlan) -> Vec<SyncedCookie> {
        let mut jar: BTreeMap<CookieKey, SyncedCookie> =
            vault.iter().map(|c| (c.key(), c.clone())).collect();
        for d in &plan.deletes {
            jar.remove(&d.key());
        }
        for c in &plan.upserts {
            jar.insert(c.key(), c.clone());
        }
        jar.into_values().collect()
    }

    #[test]
    fn cookies_deleted_in_chromium_sync_back_as_deletes() {
        let login = cookie("app.test", "login", "v1");
        let persist = cookie(".app.test", "persist", "1");
        let keep = cookie("app.test", "keep", "k");
        let other = cookie("other.test", "sid", "o");
        let vault = vec![login.clone(), persist.clone(), keep.clone(), other.clone()];
        let base = agreed(&vault);

        let browser = vec![keep.clone(), other.clone()];
        let plan = plan_sync_back(browser.clone(), &vault, &base);

        assert_eq!(
            deleted(&plan),
            vec![
                ("app.test".to_string(), "login".to_string()),
                ("app.test".to_string(), "persist".to_string()),
            ]
        );
        assert!(plan.upserts.is_empty() && plan.stale_sites.is_empty());
        assert_eq!(plan.baseline, agreed(&[keep, other]));
        // Committing the plan leaves nothing to do on the next sync-back.
        let after = plan_sync_back(browser, &committed(&vault, &plan), &plan.baseline);
        assert_eq!(
            after,
            SyncBackPlan {
                baseline: plan.baseline,
                ..Default::default()
            }
        );
    }

    #[test]
    fn a_newer_value_from_another_device_is_not_deleted() {
        let old = cookie("app.test", "session", "v1");
        let rotated = cookie("app.test", "session", "v2-from-chrome");
        // Chromium dropped `session` while the vault already moved on to Chrome's rotation.
        let base = agreed(&[old]);
        let plan = plan_sync_back(vec![], &[rotated], &base);
        assert_eq!(plan.deletes, vec![]);
        assert_eq!(plan.stale_sites, stale(&["app.test"]));
        assert_eq!(plan.baseline, base, "kept until the site is reset");
    }

    #[test]
    fn stale_browser_does_not_undo_a_rotation_or_logout() {
        let old = cookie("app.test", "session", "v1");
        let base = agreed(std::slice::from_ref(&old));
        for vault in [vec![], vec![cookie("app.test", "session", "v2")]] {
            let plan = plan_sync_back(vec![old.clone()], &vault, &base);
            assert!(plan.upserts.is_empty());
            assert!(plan.deletes.is_empty());
            assert_eq!(plan.stale_sites, stale(&["app.test"]));
            assert_eq!(plan.baseline, base);
        }
    }

    /// The agent signs out in Chromium (clears `sid` and `refresh`) while another device
    /// rotated `sid`. Merging per key would delete `refresh` next to the new `sid`.
    #[test]
    fn a_concurrent_change_to_a_site_is_never_mixed_with_chromiums() {
        let sid_a = cookie("app.test", "sid", "A");
        let refresh = cookie("app.test", "refresh", "R");
        let other = cookie("other.test", "x", "1");
        let base = agreed(&[sid_a, refresh.clone(), other.clone()]);
        let vault = vec![cookie("app.test", "sid", "B"), refresh, other.clone()];

        // The agent also cleared `other.test`, which no other device touched.
        let plan = plan_sync_back(vec![], &vault, &base);

        assert_eq!(plan.upserts, vec![]);
        assert_eq!(deleted(&plan), vec![("other.test".into(), "x".into())]);
        assert_eq!(plan.stale_sites, stale(&["app.test"]));
        assert_eq!(plan.baseline["app.test"], base["app.test"]);
    }

    /// Chromium rejected a rotation. Its old value must not overwrite the new one later,
    /// and a cookie the vault holds but Chromium never had must not be deleted.
    #[test]
    fn a_rejected_rotation_never_overwrites_or_deletes_the_new_value() {
        let old = cookie("app.test", "sid", "old");
        let new = cookie("app.test", "sid", "new");
        let pref = cookie("app.test", "pref", "1");
        let vault = vec![new.clone(), pref.clone()];

        // The reset could not expire `old` and Chromium rejected `new`.
        let base = baseline(&vault, &[old.clone(), pref.clone()]);
        let plan = plan_sync_back(vec![old.clone(), pref.clone()], &vault, &base);
        assert_eq!(
            plan,
            SyncBackPlan {
                baseline: base.clone(),
                ..Default::default()
            }
        );

        let disappeared = plan_sync_back(vec![pref.clone()], &vault, &base);
        assert!(disappeared.deletes.is_empty());
        assert_eq!(
            disappeared.baseline["app.test"].vault,
            base["app.test"].vault
        );

        // The reset expired `old` and Chromium rejected `new`: Chromium holds no `sid`.
        let base = baseline(&vault, std::slice::from_ref(&pref));
        let plan = plan_sync_back(vec![pref.clone()], &vault, &base);
        assert_eq!(
            plan,
            SyncBackPlan {
                baseline: base,
                ..Default::default()
            }
        );

        // Something the agent does to `sid` afterwards is a real change and still syncs back.
        let base = baseline(&vault, &[old, pref.clone()]);
        let mine = cookie("app.test", "sid", "agent");
        let plan = plan_sync_back(vec![mine.clone(), pref], &vault, &base);
        assert_eq!(plan.upserts, vec![mine]);
    }

    #[test]
    fn cookies_never_reconciled_with_the_vault_are_not_deleted() {
        // The vault gained `fresh` from another device before it reached Chromium.
        let fresh = cookie("app.test", "fresh", "1");
        let plan = plan_sync_back(vec![], std::slice::from_ref(&fresh), &CookieBaseline::new());
        assert_eq!(plan.deletes, vec![]);
        assert!(plan.upserts.is_empty());
        assert_eq!(plan.stale_sites, stale(&["app.test"]));
    }

    #[test]
    fn deletes_already_in_the_vault_are_not_repeated() {
        let gone = cookie("app.test", "gone", "1");
        let base = baseline(&[], std::slice::from_ref(&gone));
        let plan = plan_sync_back(vec![], &[], &base);
        assert_eq!(plan, SyncBackPlan::default());
    }

    #[test]
    fn deletes_keep_the_path_and_partition_of_the_deleted_cookie() {
        let mut deep = cookie("app.test", "k", "app");
        deep.path = "/app".into();
        let root = cookie("app.test", "k", "root");
        let mut chips = cookie("embed.test", "k", "p");
        chips.partition_key = Some(PartitionKey {
            top_level_site: Some("https://app.test".into()),
            has_cross_site_ancestor: Some(true),
        });
        let vault = vec![deep.clone(), root.clone(), chips.clone()];

        let plan = plan_sync_back(vec![root], &vault, &agreed(&vault));

        let mut got: Vec<CookieKey> = plan.deletes.iter().map(CookieDelete::key).collect();
        got.sort();
        let mut want = vec![deep.key(), chips.key()];
        want.sort();
        assert_eq!(got, want);
        assert_eq!(
            plan.deletes
                .iter()
                .find(|d| d.name == "k" && d.partition_key.is_some())
                .unwrap()
                .partition_key,
            chips.partition_key
        );
    }

    #[test]
    fn same_value_cookie_attributes_sync_once_without_echoing_chromium_normalization() {
        let mut saved = cookie("app.test", "theme", "blue");
        saved.session = false;
        saved.expiration_date = Some(1_900_000_000.123_456);
        let mut observed = saved.clone();
        observed.expiration_date = Some(1_900_000_000.123);
        let vault = [saved.clone()];
        let base = baseline(&vault, std::slice::from_ref(&observed));
        let idle = plan_sync_back(vec![observed.clone()], &vault, &base);
        assert_eq!(
            idle,
            SyncBackPlan {
                baseline: base.clone(),
                ..Default::default()
            }
        );

        let mut renewed = observed.clone();
        renewed.expiration_date = Some(1_900_000_600.0);
        let mut session = observed.clone();
        session.session = true;
        session.expiration_date = None;
        let mut strict = observed.clone();
        strict.same_site = "strict".into();
        let mut secure = observed.clone();
        secure.secure = true;
        let mut http_only = observed;
        http_only.http_only = true;
        for edit in [renewed, session, strict, secure, http_only] {
            let plan = plan_sync_back(vec![edit.clone()], &vault, &base);
            assert_eq!(plan.upserts, std::slice::from_ref(&edit));
            assert!(plan.deletes.is_empty() && plan.stale_sites.is_empty());
            let after = committed(&vault, &plan);
            assert_eq!(plan.baseline, agreed(&after));
            assert_eq!(
                plan_sync_back(vec![edit], &after, &plan.baseline),
                SyncBackPlan {
                    baseline: plan.baseline,
                    ..Default::default()
                }
            );
        }
    }

    #[test]
    fn refreshing_a_stale_cookie_cannot_undo_a_rejected_rotation_or_logout() {
        let old = cookie("app.test", "theme", "blue");
        let mut refreshed = old.clone();
        refreshed.session = false;
        refreshed.expiration_date = Some(1_900_000_000.0);
        for vault in [vec![cookie("app.test", "theme", "red")], vec![]] {
            let base = baseline(&vault, std::slice::from_ref(&old));
            let plan = plan_sync_back(vec![refreshed.clone()], &vault, &base);
            assert!(plan.upserts.is_empty() && plan.deletes.is_empty());
            assert_eq!(
                plan.baseline,
                baseline(&vault, std::slice::from_ref(&refreshed))
            );
            let gone = plan_sync_back(vec![], &vault, &plan.baseline);
            assert!(gone.upserts.is_empty() && gone.deletes.is_empty());
        }
    }

    #[test]
    fn upserts_still_sync_back_and_join_the_baseline() {
        let login = cookie("app.test", "agentlogin", "yes");
        let changed = cookie("app.test", "pref", "new");
        let vault = vec![cookie("app.test", "pref", "old")];
        let browser = vec![login.clone(), changed.clone()];
        let plan = plan_sync_back(browser.clone(), &vault, &agreed(&vault));
        assert_eq!(plan.upserts, vec![login.clone(), changed.clone()]);
        assert_eq!(plan.deletes, vec![]);
        assert_eq!(plan.baseline, agreed(&[login, changed]));
        let after = plan_sync_back(browser, &committed(&vault, &plan), &plan.baseline);
        assert!(
            after.upserts.is_empty() && after.deletes.is_empty() && after.stale_sites.is_empty()
        );
    }

    /// The baseline a sync-back predicts must equal what the store then holds. Otherwise the next
    /// sync-back would take the agent's own write for another device's and reset the site.
    #[tokio::test]
    async fn a_committed_sync_back_matches_the_stored_site() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = SyncStore::open(dir.path(), "node".into())?;
        let vault = "personal".to_string();
        let kept = cookie("app.test", "keep", "1");
        let gone = cookie("app.test", "gone", "1");
        store
            .apply_cookie_delta(
                vault.clone(),
                "peer".into(),
                vec![kept.clone(), gone.clone()],
                vec![],
                vec![],
                Source::Local,
            )
            .await?;
        let saved = store.all_cookies(vault.clone()).await?;
        let login = cookie_from_cdp(&json!({
            "name": "login", "value": "yes", "domain": ".app.test", "path": "/",
            "secure": true, "httpOnly": true, "sameSite": "None",
            "expires": 1_900_000_000.123_456, "session": false,
            "partitionKey": { "topLevelSite": "https://top.test", "hasCrossSiteAncestor": false },
        }))
        .unwrap();
        let browser = vec![kept, login];

        let plan = plan_sync_back(browser.clone(), &saved, &agreed(&saved));
        assert_eq!((plan.upserts.len(), plan.deletes.len()), (1, 1));
        store
            .apply_cookie_delta(
                vault.clone(),
                "agent".into(),
                plan.upserts,
                plan.deletes,
                saved,
                Source::Headless,
            )
            .await?;

        let saved = store.all_cookies(vault).await?;
        let again = plan_sync_back(browser, &saved, &plan.baseline);
        assert_eq!(
            again,
            SyncBackPlan {
                baseline: plan.baseline,
                ..Default::default()
            }
        );
        Ok(())
    }

    /// A device-bound site's live session never reaches the vault, and another device's copy
    /// never makes it stale, so it is never reset either. Other sites sync as usual.
    #[test]
    fn protected_sites_are_never_exported_marked_stale_or_reset() {
        let bound_old = cookie("bound.test", "__Host-sid", "registered-elsewhere");
        let pref = cookie("bound.test", "pref", "1");
        let app = cookie("app.test", "sid", "a");
        let vault = vec![bound_old.clone(), pref.clone(), app.clone()];
        let base = agreed(&vault);
        let protected = stale(&["bound.test"]);

        // Chromium refreshed its bound cookie, dropped `pref` and changed app.test.
        let bound_live = cookie("bound.test", "__Host-sid", "refreshed-here");
        let app_new = cookie("app.test", "sid", "b");
        let browser = vec![bound_live.clone(), app_new.clone()];
        let plan = super::plan_sync_back(browser.clone(), &vault, &base, &protected);
        assert_eq!(plan.upserts, vec![app_new.clone()]);
        assert!(plan.deletes.is_empty(), "{:?}", plan.deletes);
        assert!(plan.stale_sites.is_empty());
        assert!(!plan.baseline.contains_key("bound.test"));
        assert_eq!(
            plan.baseline["app.test"],
            agreed(std::slice::from_ref(&app_new))["app.test"]
        );

        // Another device then pushes an old session for the bound site: still not stale.
        let pushed = vec![cookie("bound.test", "__Host-sid", "stale-laptop"), app_new];
        let plan = super::plan_sync_back(browser.clone(), &pushed, &plan.baseline, &protected);
        assert_eq!(
            plan,
            SyncBackPlan {
                baseline: plan.baseline.clone(),
                ..Default::default()
            }
        );
        assert!(!plan.baseline.contains_key("bound.test"));

        // Without protection the same push would reset Chromium's live session.
        let unprotected = plan_sync_back(browser, &pushed, &base);
        assert!(unprotected.stale_sites.contains("bound.test"));
    }

    #[test]
    fn cdp_cookies_convert_to_vault_cookies() {
        let host = cookie_from_cdp(&json!({
            "name": "persist", "value": "1", "domain": "h1.localhost", "path": "/",
            "secure": false, "httpOnly": true, "sameSite": "Lax", "expires": 2e9, "session": false,
        }))
        .unwrap();
        assert!(host.host_only && host.http_only && !host.session);
        assert_eq!(host.expiration_date, Some(2e9));
        assert_eq!(host.same_site, "lax");
        let session = cookie_from_cdp(&json!({
            "name": "s", "value": "", "domain": ".h1.localhost", "expires": -1, "session": true,
        }))
        .unwrap();
        assert!(!session.host_only && session.session && session.expiration_date.is_none());
        assert_eq!(session.key(), cookie(".h1.localhost", "s", "").key());
        assert!(cookie_from_cdp(&json!({ "value": "x", "domain": "a.test" })).is_none());
    }
}

#[cfg(test)]
mod dbsc_tests {
    use super::*;

    fn event(method: &str, params: Value) -> CdpEvent {
        CdpEvent {
            session_id: Some("S1".into()),
            method: method.into(),
            params,
        }
    }

    fn seen(site: &str, status: &'static str, session: Option<&str>) -> DbscSighting {
        DbscSighting {
            site: site.into(),
            status,
            session_id: session.map(ToOwned::to_owned),
        }
    }

    #[test]
    fn protected_sites_persist_privately_and_reload() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let profile = dir.path().join("profiles").join("personal");
        let sites = ProtectedSites::open(&profile);
        assert!(sites.list().is_empty());

        let first = sites.protect(
            "https://Login.Vault.test:8443/start",
            "login",
            "manual",
            None,
        )?;
        assert_eq!(first.site_key, "vault.test");
        assert_eq!(
            (first.source.as_str(), first.status.as_str()),
            ("login", "manual")
        );
        assert!(sites.contains("vault.test") && sites.contains("https://app.vault.test/"));

        // Statuses only rise, the first source stays and a session id is kept.
        let upgraded = sites.protect("vault.test", "dbsc", "refreshVerified", Some("s1".into()))?;
        assert_eq!(upgraded.status, "refreshVerified");
        assert_eq!(upgraded.source, "login");
        assert_eq!(upgraded.detected_at, first.detected_at);
        let kept = sites.protect("vault.test", "dbsc", "registrationObserved", None)?;
        assert_eq!(kept, upgraded);
        sites.protect(
            "other.test",
            "dbsc",
            "registrationObserved",
            Some("s2".into()),
        )?;

        let path = profile.join(PROTECTED_SITES_FILE);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path)?.permissions().mode() & 0o777,
                0o600
            );
        }
        let reopened = ProtectedSites::open(&profile);
        assert_eq!(reopened.list(), sites.list());
        assert_eq!(
            reopened.keys()?,
            ["other.test", "vault.test"].map(String::from).into()
        );

        assert!(reopened.unprotect("https://other.test/x")?);
        assert!(!reopened.unprotect("other.test")?);
        assert_eq!(
            ProtectedSites::open(&profile).keys()?,
            ["vault.test".to_string()].into()
        );
        assert!(
            sites
                .protect("not a site/", "manual", "manual", None)
                .is_err()
        );
        Ok(())
    }

    /// A damaged list must stop the launch, which would otherwise reset protected sites, and
    /// must never be overwritten until it reads cleanly again.
    #[test]
    fn a_damaged_site_list_fails_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(PROTECTED_SITES_FILE);
        let sites = ProtectedSites::open(dir.path());
        sites.protect("vault.test", "dbsc", "registrationObserved", None)?;
        std::fs::write(&path, b"{ not json")?;
        assert!(sites.reload().is_err());
        assert!(sites.damaged().is_some());
        assert!(
            sites.contains("vault.test"),
            "memory keeps the last good list"
        );
        assert!(
            sites.contains("unrelated.test"),
            "every site stays local while the list is damaged"
        );
        assert!(sites.keys().is_err(), "sync-back cannot export");
        assert!(
            sites
                .protect("other.test", "manual", "manual", None)
                .is_err()
        );
        assert!(sites.unprotect("vault.test").is_err());
        assert_eq!(std::fs::read(&path)?, b"{ not json", "never overwritten");

        for data in [
            r#"{}"#,
            r#"{"sites":[{"siteKey":"user@host","source":"manual","status":"manual","detectedAt":1,"updatedAt":1}]}"#,
        ] {
            std::fs::write(&path, data)?;
            assert!(sites.reload().is_err());
            assert!(sites.contains("unrelated.test"));
            assert!(sites.unprotect("vault.test").is_err());
            assert_eq!(std::fs::read_to_string(&path)?, data);
        }

        // Opening a damaged file is no different from reloading one.
        let opened = ProtectedSites::open(dir.path());
        assert!(opened.damaged().is_some() && opened.contains("any.test"));
        assert!(opened.keys().is_err() && opened.list().is_empty());

        // Once the file reads cleanly, changes work again.
        std::fs::write(&path, br#"{ "sites": [] }"#)?;
        let record = opened.protect("other.test", "manual", "manual", None)?;
        assert_eq!(record.site_key, "other.test");
        assert!(opened.damaged().is_none());
        assert_eq!(opened.keys()?, ["other.test".to_string()].into());
        sites.reload()?;
        assert!(!sites.contains("unrelated.test"));
        Ok(())
    }

    #[test]
    fn site_keys_drop_ports_and_paths_and_refuse_non_sites() {
        for (input, key) in [
            ("vault.test", "vault.test"),
            ("vault.test:8443", "vault.test"),
            ("Login.Vault.test:8443/start", "vault.test"),
            ("https://app.vault.test:9/x", "vault.test"),
            (".vault.test", "vault.test"),
            ("127.0.0.1:8080", "127.0.0.1"),
            ("[::1]:8080", "::1"),
            ("localhost", "localhost"),
        ] {
            assert_eq!(valid_site_key(input).unwrap(), key, "{input}");
        }
        for bad in [
            "",
            "not a site/",
            "https://a.test/b c",
            "https://@a.test",
            "https://a.\ttest",
            "http:///a.test",
            "user@vault.test",
            "ftp://vault.test",
            "https://",
        ] {
            assert!(valid_site_key(bad).is_err(), "{bad}");
        }
        let dir = tempfile::tempdir().unwrap();
        let sites = ProtectedSites::open(dir.path());
        let record = sites
            .protect("vault.test:8443", "manual", "manual", None)
            .unwrap();
        assert_eq!(record.site_key, "vault.test");
        assert!(sites.contains("https://vault.test/") && sites.contains("vault.test:1"));
    }

    #[test]
    fn a_key_stored_with_a_port_can_still_be_removed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(
            dir.path().join(PROTECTED_SITES_FILE),
            br#"{ "sites": [{ "siteKey": "vault.test:8443", "source": "manual", "status": "manual", "detectedAt": 1, "updatedAt": 1 }] }"#,
        )?;
        let sites = ProtectedSites::open(dir.path());
        assert!(sites.contains("vault.test"));
        assert!(sites.unprotect("vault.test:8443")?);
        assert!(sites.list().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn vault_browsers_load_protected_sites_and_lock_tabs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = SyncStore::open(dir.path(), "node".into())?;
        let env = Arc::new(LaunchEnv::default());
        let vb = VaultBrowser::new(dir.path(), "personal", store.clone(), false, env.clone());
        vb.protect_site("https://vault.test/login", "login", "manual", None)?;
        let again = VaultBrowser::new(dir.path(), "personal", store.clone(), false, env.clone());
        assert!(again.is_site_protected("vault.test"));
        assert!(again.is_site_protected("https://sub.vault.test:9/x"));
        assert!(!again.is_site_protected("example.com"));
        let other = VaultBrowser::new(dir.path(), "work", store, false, env);
        assert!(other.protected_sites().is_empty(), "sites are per identity");
        assert!(!again.dbsc_status().protected_sites.is_empty());

        // Nothing runs yet, so there are no cookies to clear.
        assert_eq!(again.clear_site_cookies("vault.test").await?, 0);

        assert!(!again.takeover_active());
        let agent = again.tool_access()?;
        assert!(again.access.try_write().is_err());
        drop(agent);
        let hold = again.access.try_write().unwrap();
        assert!(again.takeover_active());
        assert!(again.tool_access().is_err());
        assert_eq!(again.sync_back_cookies().await?, 0);
        assert_eq!(again.apply_cookie_delta(&[], &[]).await?.applied, 0);
        drop(hold);
        assert!(!again.takeover_active());
        Ok(())
    }

    /// A sign-in that passes through an identity provider protects it too, including
    /// changes to cookie attributes alone. Unchanged cookies protect nothing.
    #[test]
    fn a_takeover_protects_every_site_it_set_cookies_for() {
        let cookie = |domain: &str, name: &str, value: &str| SyncedCookie {
            name: name.into(),
            value: value.into(),
            domain: domain.into(),
            path: "/".into(),
            secure: true,
            http_only: true,
            host_only: false,
            same_site: "lax".into(),
            expiration_date: None,
            session: true,
            store_id: String::new(),
            partition_key: None,
        };
        let before: BTreeSet<_> = [
            cookie(".idp.test", "pref", "dark"),
            cookie(".shared.test", "sid", "old"),
            cookie(".quiet.test", "sid", "same"),
            cookie(".attrs.test", "sid", "same"),
        ]
        .iter()
        .map(CookieFingerprint::of)
        .collect();
        let browser = [
            cookie(".mail.test", "session", "new"),
            cookie(".idp.test", "pref", "dark"),
            cookie("accounts.idp.test", "SID", "signed-in"),
            cookie(".shared.test", "sid", "rotated"),
            cookie(".quiet.test", "sid", "same"),
            SyncedCookie {
                http_only: false,
                ..cookie(".attrs.test", "sid", "same")
            },
        ];
        assert_eq!(
            takeover_sites(&browser, &before),
            ["attrs.test", "idp.test", "mail.test", "shared.test"]
                .map(String::from)
                .into()
        );
    }

    #[test]
    fn software_keys_and_the_real_keychain_only_apply_where_they_belong() {
        let vars = |set: &'static [&'static str]| {
            move |name: &str| set.contains(&name).then(|| "1".to_string())
        };
        let all = vars(&["SQUISHY_DBSC_SOFTWARE_KEYS", "SQUISHY_REAL_KEYCHAIN"]);
        let linux = LaunchEnv::from_vars("linux", all);
        assert!(linux.dbsc_software_keys && linux.mock_keychain);
        assert_eq!(linux.dbsc_tier("linux"), (true, "software-testing"));
        for platform in ["macos", "windows"] {
            let env = LaunchEnv::from_vars(platform, vars(&["SQUISHY_DBSC_SOFTWARE_KEYS"]));
            assert!(!env.dbsc_software_keys, "{platform} keeps its hardware key");
            assert!(
                env.mock_keychain,
                "{platform} keeps the mock keychain by default"
            );
        }
        assert_eq!(
            LaunchEnv::from_vars("windows", all).dbsc_tier("windows"),
            (true, "hardware")
        );
        let mac = LaunchEnv::from_vars("macos", vars(&["SQUISHY_DBSC_SOFTWARE_KEYS"]));
        assert_eq!(mac.dbsc_tier("macos"), (false, "unsupported"));
        let enclave = LaunchEnv::from_vars("macos", all);
        assert!(!enclave.mock_keychain && !enclave.dbsc_software_keys);
        assert_eq!(enclave.dbsc_tier("macos"), (true, "hardware"));
        assert_eq!(
            LaunchEnv::from_vars("linux", vars(&[])),
            LaunchEnv {
                mock_keychain: true,
                ..LaunchEnv::default()
            }
        );
        // The switch itself is compiled in only on Linux.
        let cmd = chromium_command(Path::new("chrome"), Path::new("/p"), false, &linux);
        let software = cmd
            .as_std()
            .get_args()
            .any(|a| a.to_string_lossy().contains("SoftwareKeysForManualTesting"));
        assert_eq!(software, cfg!(target_os = "linux"));
    }

    #[test]
    fn dbsc_support_is_reported_honestly() {
        let stock = LaunchEnv {
            mock_keychain: true,
            ..LaunchEnv::default()
        };
        let testing = LaunchEnv {
            dbsc_software_keys: true,
            ..stock.clone()
        };
        let enclave = LaunchEnv {
            mock_keychain: false,
            ..LaunchEnv::default()
        };
        assert_eq!(stock.dbsc_tier("linux"), (false, "unsupported"));
        assert_eq!(testing.dbsc_tier("linux"), (true, "software-testing"));
        assert_eq!(stock.dbsc_tier("windows"), (true, "hardware"));
        assert_eq!(stock.dbsc_tier("macos"), (false, "unsupported"));
        assert_eq!(enclave.dbsc_tier("macos"), (true, "hardware"));
        // The mock keychain is why macOS cannot bind, and the note says how to change it.
        assert!(
            stock
                .dbsc_note("macos")
                .is_some_and(|n| n.contains("SQUISHY_REAL_KEYCHAIN"))
        );
        assert_eq!(enclave.dbsc_note("macos"), None);
        assert_eq!(stock.dbsc_note("linux"), None);
        assert_eq!(stock.dbsc_tier("freebsd"), (false, "unsupported"));
        let status = serde_json::to_value(testing.dbsc_status(Vec::new())).unwrap();
        assert_eq!(status["platform"], std::env::consts::OS);
        assert!(status["protectedSites"].as_array().unwrap().is_empty());
    }

    #[test]
    fn dbsc_events_name_the_bound_sites() {
        let mut requests = RequestUrls::new();
        let added = event(
            "Network.deviceBoundSessionsAdded",
            json!({ "sessions": [
                { "key": { "site": "https://vault.test", "id": "s1" }, "refreshUrl": "/r" },
                { "key": { "site": "https://a.corp.test:8443", "id": "s2" } },
                { "key": {} },
            ]}),
        );
        assert_eq!(
            observe_dbsc(&added, &mut requests, false),
            vec![
                seen("vault.test", "registrationObserved", Some("s1")),
                seen("corp.test", "registrationObserved", Some("s2")),
            ]
        );
        let updated = event(
            "Network.deviceBoundSessionsAddedOrUpdated",
            added.params.clone(),
        );
        assert_eq!(observe_dbsc(&updated, &mut requests, false).len(), 2);

        let created = event(
            "Network.deviceBoundSessionEventOccurred",
            json!({ "eventId": "1", "site": "https://vault.test", "succeeded": true,
                    "sessionId": "s1", "creationEventDetails": { "fetchResult": "Success" } }),
        );
        assert_eq!(
            observe_dbsc(&created, &mut requests, false),
            vec![seen("vault.test", "registrationObserved", Some("s1"))]
        );
        let refreshed = event(
            "Network.deviceBoundSessionEventOccurred",
            json!({ "site": "https://vault.test", "succeeded": true, "sessionId": "s1",
                    "refreshEventDetails": { "refreshResult": "Refreshed" } }),
        );
        assert_eq!(
            observe_dbsc(&refreshed, &mut requests, false),
            vec![seen("vault.test", "refreshVerified", Some("s1"))]
        );
        for params in [
            json!({ "site": "https://vault.test", "refreshEventDetails": { "refreshResult": "ServerError" } }),
            json!({ "site": "https://vault.test", "succeeded": false, "creationEventDetails": {} }),
            json!({ "site": "https://vault.test", "terminationEventDetails": {} }),
        ] {
            let ev = event("Network.deviceBoundSessionEventOccurred", params);
            assert!(observe_dbsc(&ev, &mut requests, true).is_empty());
        }
    }

    #[test]
    fn registration_headers_protect_a_site_only_where_chromium_can_bind() {
        let sent = event(
            "Network.requestWillBeSent",
            json!({ "requestId": "r1", "request": { "url": "https://www.hybrid.test/login" } }),
        );
        let offered = event(
            "Network.responseReceivedExtraInfo",
            json!({ "requestId": "r1", "headers": { "Secure-Session-Registration": "(ES256);path=\"/dbsc\"" } }),
        );
        let challenge = event(
            "Network.responseReceived",
            json!({"response": {"url": "https://hybrid.test/", "headers": {"secure-session-challenge": "x"}}}),
        );
        let mut requests = RequestUrls::new();
        assert_eq!(
            observe_dbsc(&challenge, &mut requests, true),
            vec![seen("hybrid.test", "headerObserved", None)]
        );
        assert!(observe_dbsc(&challenge, &mut requests, false).is_empty());
        let plain = event(
            "Network.responseReceivedExtraInfo",
            json!({ "requestId": "r1", "headers": { "content-type": "text/html" } }),
        );
        let mut requests = RequestUrls::new();
        assert!(observe_dbsc(&sent, &mut requests, true).is_empty());
        assert!(observe_dbsc(&plain, &mut requests, true).is_empty());
        assert_eq!(
            observe_dbsc(&offered, &mut requests, true),
            vec![seen("hybrid.test", "headerObserved", None)]
        );
        assert!(observe_dbsc(&offered, &mut requests, false).is_empty());

        // Request ids are per tab session.
        let mut other_tab = offered.clone();
        other_tab.session_id = Some("S2".into());
        assert!(observe_dbsc(&other_tab, &mut requests, true).is_empty());
        let done = event("Network.loadingFinished", json!({ "requestId": "r1" }));
        observe_dbsc(&done, &mut requests, true);
        assert!(requests.is_empty());
    }

    #[test]
    fn viewer_input_maps_to_cdp_input() {
        let parse = |v: Value| serde_json::from_value::<RemoteInput>(v).unwrap().command();
        let (method, params) =
            parse(json!({ "type": "mouse", "event": "down", "x": 10.5, "y": 20 })).unwrap();
        assert_eq!(method, "Input.dispatchMouseEvent");
        assert_eq!(params["type"], "mousePressed");
        assert_eq!(
            (params["button"].as_str(), params["clickCount"].as_u64()),
            (Some("left"), Some(1))
        );
        let (_, moved) =
            parse(json!({ "type": "mouse", "event": "move", "x": 1, "y": 2 })).unwrap();
        assert_eq!(
            (moved["button"].as_str(), moved["clickCount"].as_u64()),
            (Some("none"), Some(0))
        );

        let (method, key) = parse(json!({
            "type": "key", "event": "down", "key": "a", "code": "KeyA", "keyCode": 65, "text": "a"
        }))
        .unwrap();
        assert_eq!(method, "Input.dispatchKeyEvent");
        assert_eq!(
            (key["type"].as_str(), key["text"].as_str()),
            (Some("keyDown"), Some("a"))
        );
        assert_eq!(key["windowsVirtualKeyCode"], 65);
        let (_, raw) =
            parse(json!({ "type": "key", "event": "down", "key": "Tab", "code": "Tab" })).unwrap();
        assert_eq!(raw["type"], "rawKeyDown");
        assert!(raw.get("text").is_none());
        let (_, up) =
            parse(json!({ "type": "key", "event": "up", "key": "a", "text": "a" })).unwrap();
        assert!(up.get("text").is_none());

        let (method, wheel) =
            parse(json!({ "type": "wheel", "x": 5, "y": 5, "deltaY": 120 })).unwrap();
        assert_eq!(
            (method, wheel["type"].as_str()),
            ("Input.dispatchMouseEvent", Some("mouseWheel"))
        );
        assert_eq!(
            parse(json!({ "type": "text", "text": "pw" })).unwrap().0,
            "Input.insertText"
        );
        assert_eq!(
            parse(json!({ "type": "navigate", "url": "https://vault.test/" })).unwrap(),
            ("Page.navigate", json!({ "url": "https://vault.test/" }))
        );
        for bad in [
            json!({ "type": "navigate", "url": "javascript:alert(1)" }),
            json!({ "type": "navigate", "url": "file:///etc/passwd" }),
            json!({ "type": "mouse", "event": "drag", "x": 1, "y": 1 }),
            json!({ "type": "mouse", "event": "down", "x": 1, "y": 1, "button": "back" }),
            json!({ "type": "key", "event": "press", "key": "a" }),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
        assert!(
            serde_json::from_value::<RemoteInput>(json!({ "type": "eval", "expression": "1" }))
                .is_err()
        );
    }

    #[test]
    fn fetch_methods_are_http_tokens() {
        for ok in ["GET", "POST", "PATCH", "PROPFIND", "M-SEARCH"] {
            assert!(valid_method(ok), "{ok}");
        }
        for bad in ["", "GET POST", "GE\nT", "G\"T", "GET:"] {
            assert!(!valid_method(bad), "{bad:?}");
        }
    }
}
