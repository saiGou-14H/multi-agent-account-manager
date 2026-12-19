//! Muse email + password + TOTP protocol login.
//!
//! The browser login flow uses Meta's native auth waterfall (`restart`,
//! `send-otp`, `confirm-password`, `two-factor`, `select-account`) and then
//! posts the resulting `frl_access_token` to the session bootstrap endpoint.
//! This module executes the same requests without driving a visible page.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use blake2::digest::{Update as BlakeUpdate, VariableOutput};
use blake2::Blake2bVar;
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use hmac::{Hmac, Mac};
use poly1305::universal_hash::UniversalHash;
use poly1305::Poly1305;
use rand::rngs::OsRng;
use regex::Regex;
use reqwest::header::HeaderMap;
use reqwest::{Client, Method};
use serde_json::{json, Value};
use sha1::Sha1;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::sleep;
use url::Url;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

const MUSE: &str = "https://muse.ai";
const AUTH: &str = "https://auth.meta.com";
const GRAPHQL: &str = "https://auth.meta.com/api/graphql/";
const DESKTOP_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36";
const ACCEPT_LANG: &str = "ja,en-US;q=0.9,en;q=0.8";
const SEC_CH_UA: &str = r#""Chromium";v="142", "Google Chrome";v="142", "Not_A Brand";v="99""#;
const SEC_CH_UA_PLATFORM: &str = r#""macOS""#;
const DEFAULT_YESCAPTCHA_BASE: &str = "https://api.yescaptcha.com";
const DEFAULT_RECAPTCHA_SITE_KEY: &str = "6LdktRgnAAAAAFQ6icovYI2-masYLFjEFyzQzpix";
const DEFAULT_RECAPTCHA_REFERER: &str = "https://www.fbsbx.com/";
const DOC_SUBMIT: &str = "29064235276606452";
const DOC_POLL: &str = "25312397098440351";
const FRIENDLY_SUBMIT: &str = "FRLUFACSubmitActionMutation";
const FRIENDLY_POLL: &str = "useFRLUFACRedirectToNextOnceClearedQuery";
const ASBD_ID: &str = "359341";
const DEFAULT_DYN: &str = "7xe6E5q5U5ObwKBAg5S1Dxu13w8CewSwMwNw9G2S0lW4o0B-q1ew2io2awpUO0n24o5-0Bo7O2l0Fwqo31w9O0H8-U2zxe2GewbS361qw8Xwn82Lw6OyES1Tw8W0Lo6-1FwCwe-1Iw4swUw8S1Tw4-w3C8doW0DE6K";

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Muse2faImportItem {
  pub email: String,
  pub password: String,
  pub totp_secret: String,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Muse2faImportItemResult {
  pub index: usize,
  pub alias: String,
  pub ok: bool,
  pub uuid: Option<String>,
  pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MuseLoginResult {
  pub ok: bool,
  pub stage: String,
  pub error: String,
  pub cookie_header: String,
  pub final_url: String,
}

impl MuseLoginResult {
  fn ok(cookie_header: String, final_url: String) -> Self {
    Self {
      ok: true,
      stage: "completed".to_string(),
      error: String::new(),
      cookie_header,
      final_url,
    }
  }

  fn fail(stage: &str, error: impl Into<String>) -> Self {
    Self {
      ok: false,
      stage: stage.to_string(),
      error: error.into(),
      cookie_header: String::new(),
      final_url: String::new(),
    }
  }
}

#[derive(Clone, Debug)]
struct CookieEntry {
  name: String,
  value: String,
  domain: String,
  path: String,
}

#[derive(Default, Clone, Debug)]
struct CookieJar {
  entries: Vec<CookieEntry>,
}

impl CookieJar {
  fn update_from_headers(&mut self, url: &Url, headers: &HeaderMap) {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    for value in headers.get_all("set-cookie").iter() {
      let Ok(raw) = value.to_str() else { continue };
      let mut pieces = raw.split(';');
      let Some(pair) = pieces.next() else { continue };
      let Some((name, val)) = pair.split_once('=') else { continue };
      let name = name.trim();
      if name.is_empty() {
        continue;
      }
      let mut domain = host.clone();
      let mut path = "/".to_string();
      let mut expired = false;
      for attr in pieces {
        let attr = attr.trim();
        let Some((k, v)) = attr.split_once('=') else {
          if attr.eq_ignore_ascii_case("secure") || attr.eq_ignore_ascii_case("httponly") {
            continue;
          }
          continue;
        };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        if k == "domain" && !v.is_empty() {
          domain = v.trim_start_matches('.').to_ascii_lowercase();
        } else if k == "path" && !v.is_empty() {
          path = v.to_string();
        } else if k == "max-age" {
          if v.parse::<i64>().ok().unwrap_or(1) <= 0 {
            expired = true;
          }
        } else if k == "expires" {
          let low = v.to_ascii_lowercase();
          if low.contains("1970") || low.contains("1969") {
            expired = true;
          }
        }
      }
      self.entries.retain(|e| {
        !(e.name == name && e.domain == domain && e.path == path)
      });
      if !expired {
        self.entries.push(CookieEntry {
          name: name.to_string(),
          value: val.trim().to_string(),
          domain,
          path,
        });
      }
    }
  }

  fn set(&mut self, name: &str, value: &str, domain: &str, path: &str) {
    let domain = domain.trim_start_matches('.').to_ascii_lowercase();
    self.entries.retain(|e| !(e.name == name && e.domain == domain && e.path == path));
    self.entries.push(CookieEntry {
      name: name.to_string(),
      value: value.to_string(),
      domain,
      path: path.to_string(),
    });
  }

  fn header_for(&self, url: &Url) -> String {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let path = url.path();
    let mut parts = Vec::new();
    for e in &self.entries {
      let domain_match = host == e.domain
        || host.ends_with(&format!(".{}", e.domain));
      let path_match = path.starts_with(&e.path);
      if domain_match && path_match {
        parts.push(format!("{}={}", e.name, e.value));
      }
    }
    parts.join("; ")
  }

  fn get(&self, name: &str) -> Option<String> {
    self
      .entries
      .iter()
      .rev()
      .find(|e| e.name == name)
      .map(|e| e.value.clone())
  }
}

struct Resp {
  status: u16,
  url: String,
  location: String,
  body: Vec<u8>,
  text: String,
}

fn build_client(proxy_url: Option<&Url>, timeout_secs: u64) -> Result<Client, String> {
  let mut builder = crate::platform::new_reqwest_client_builder_with_alpn(false)
    .tcp_nodelay(true)
    .user_agent(DESKTOP_UA)
    .connect_timeout(Duration::from_secs(12))
    .timeout(Duration::from_secs(timeout_secs))
    .redirect(reqwest::redirect::Policy::none());
  if let Some(proxy) = proxy_url {
    let effective = crate::proxy_bridge::resolve_local_http_proxy(proxy)?;
    let req_proxy = reqwest::Proxy::all(effective.as_str())
      .map_err(|e| format!("构造 Muse 登录代理失败: {e}"))?;
    builder = builder.proxy(req_proxy);
  }
  builder
    .build()
    .map_err(|e| format!("初始化 Muse 登录 HTTP 客户端失败: {e}"))
}

async fn send_once(
  client: &Client,
  jar: &mut CookieJar,
  method: Method,
  url: &str,
  headers: &[(String, String)],
  body: Option<Vec<u8>>,
  content_type: Option<&str>,
) -> Result<Resp, String> {
  let parsed = Url::parse(url).map_err(|e| format!("无效 URL {url}: {e}"))?;
  let mut req = client.request(method, parsed.clone());
  for (k, v) in headers {
    if !v.is_empty() {
      req = req.header(k, v);
    }
  }
  if let Some(ct) = content_type {
    req = req.header("Content-Type", ct);
  }
  let cookie = jar.header_for(&parsed);
  if !cookie.is_empty() {
    req = req.header("Cookie", cookie);
  }
  if let Some(bytes) = body {
    req = req.body(bytes);
  }
  let resp = req
    .send()
    .await
    .map_err(|e| format!("Muse 请求失败 {url}: {e}"))?;
  let status = resp.status().as_u16();
  let final_url = resp.url().to_string();
  let headers_map = resp.headers().clone();
  let location = headers_map
    .get("location")
    .and_then(|v| v.to_str().ok())
    .unwrap_or("")
    .to_string();
  let bytes = resp
    .bytes()
    .await
    .map_err(|e| format!("读取 Muse 响应失败 {url}: {e}"))?;
  let final_parsed = Url::parse(&final_url).unwrap_or(parsed);
  jar.update_from_headers(&final_parsed, &headers_map);
  let text = String::from_utf8_lossy(&bytes).to_string();
  Ok(Resp {
    status,
    url: final_url,
    location,
    body: bytes.to_vec(),
    text,
  })
}

async fn follow(
  client: &Client,
  jar: &mut CookieJar,
  method: Method,
  url: &str,
  headers: &[(String, String)],
  body: Option<Vec<u8>>,
  content_type: Option<&str>,
  max_hops: usize,
) -> Result<Resp, String> {
  let mut cur_url = url.to_string();
  let mut cur_method = method;
  let mut cur_body = body;
  let mut cur_ct = content_type.map(ToString::to_string);
  let mut hops = 0;
  loop {
    let resp = send_once(
      client,
      jar,
      cur_method.clone(),
      &cur_url,
      headers,
      cur_body.clone(),
      cur_ct.as_deref(),
    )
    .await?;
    if resp.status >= 300 && resp.status < 400 && !resp.location.is_empty() {
      if hops >= max_hops {
        return Err(format!("重定向次数超过 {max_hops}"));
      }
      let base = Url::parse(&resp.url).map_err(|e| e.to_string())?;
      cur_url = base
        .join(&resp.location)
        .map_err(|e| format!("无效重定向地址 {}: {e}", resp.location))?
        .to_string();
      cur_method = Method::GET;
      cur_body = None;
      cur_ct = None;
      hops += 1;
      continue;
    }
    return Ok(resp);
  }
}

async fn post_json(
  client: &Client,
  jar: &mut CookieJar,
  url: &str,
  headers: &[(String, String)],
  body: &Value,
) -> Result<Resp, String> {
  let bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
  send_once(
    client,
    jar,
    Method::POST,
    url,
    headers,
    Some(bytes),
    Some("application/json"),
  )
  .await
}

async fn post_form(
  client: &Client,
  jar: &mut CookieJar,
  url: &str,
  headers: &[(String, String)],
  body: &[(String, String)],
) -> Result<Resp, String> {
  let mut ser = url::form_urlencoded::Serializer::new(String::new());
  for (k, v) in body {
    ser.append_pair(k, v);
  }
  let encoded = ser.finish().into_bytes();
  send_once(
    client,
    jar,
    Method::POST,
    url,
    headers,
    Some(encoded),
    Some("application/x-www-form-urlencoded"),
  )
  .await
}

fn parse_json(text: &str) -> Value {
  let mut s = text.trim();
  if let Some(idx) = s.find("for (;;);") {
    s = &s[idx + 8..];
  }
  serde_json::from_str(s).unwrap_or_else(|_| Value::Null)
}

fn now_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

pub(crate) fn normalize_totp_secret(raw: &str) -> String {
  let mut s = raw.trim().to_string();
  if s.to_ascii_lowercase().starts_with("otpauth://") {
    if let Some(start) = s.find("secret=") {
      let from = start + "secret=".len();
      let end = s[from..].find('&').map(|i| from + i).unwrap_or(s.len());
      s = s[from..end].to_string();
      s = url::form_urlencoded::parse(s.as_bytes())
        .next()
        .map(|(k, _)| k.into_owned())
        .unwrap_or(s);
    }
  }
  s = s
    .chars()
    .filter(|c| !c.is_whitespace() && *c != '-')
    .collect::<String>()
    .to_ascii_uppercase();
  while s.ends_with('=') {
    s.pop();
  }
  s
}

fn totp_code(secret: &str, epoch_secs: u64, digits: usize) -> Result<String, String> {
  let normalized = normalize_totp_secret(secret);
  if normalized.len() < 8 {
    return Err("2FA Secret 太短".to_string());
  }
  let key = BASE32_NOPAD
    .decode(normalized.as_bytes())
    .map_err(|_| "2FA Secret 不是合法 Base32".to_string())?;
  if key.is_empty() {
    return Err("2FA Secret 为空".to_string());
  }
  let counter = epoch_secs / 30;
  let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&key).map_err(|e| e.to_string())?;
  <Hmac<Sha1> as Mac>::update(&mut mac, &counter.to_be_bytes());
  let hash = mac.finalize().into_bytes();
  let offset = (hash[hash.len() - 1] & 0x0f) as usize;
  let binary = ((hash[offset] & 0x7f) as u32) << 24
    | (hash[offset + 1] as u32) << 16
    | (hash[offset + 2] as u32) << 8
    | (hash[offset + 3] as u32);
  let width = digits.clamp(4, 9);
  let modulo = 10u32.pow(width as u32);
  Ok(format!("{:0width$}", binary % modulo, width = width))
}

fn parse_public_key(raw: &str) -> Result<[u8; 32], String> {
  let value = raw.trim();
  let decoded = if value.len() == 64 {
    HEXLOWER
      .decode(value.as_bytes())
      .ok()
      .or_else(|| B64.decode(value).ok())
  } else {
    B64.decode(value).ok()
  };
  let bytes = decoded.ok_or_else(|| "password_encryption.public_key 非法".to_string())?;
  if bytes.len() != 32 {
    return Err("password_encryption.public_key 长度错误".to_string());
  }
  let mut out = [0u8; 32];
  out.copy_from_slice(&bytes);
  Ok(out)
}

fn hsalsa20(key: &[u8; 32], input: &[u8; 16]) -> [u8; 32] {
  const SIGMA: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
  fn le32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]])
  }
  let k = |i: usize| le32(key, i * 4);
  let n = |i: usize| le32(input, i * 4);
  let mut x = [
    SIGMA[0], k(0), k(1), k(2), k(3), SIGMA[1], n(0), n(1), n(2), n(3), SIGMA[2], k(4), k(5),
    k(6), k(7), SIGMA[3],
  ];
  salsa20_rounds(&mut x);
  let out_words = [x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]];
  let mut out = [0u8; 32];
  for (i, word) in out_words.iter().enumerate() {
    out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
  }
  out
}

fn salsa20_block(key: &[u8; 32], nonce: &[u8; 8], counter: u64) -> [u8; 64] {
  const SIGMA: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
  fn le32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]])
  }
  let k = |i: usize| le32(key, i * 4);
  let n = |i: usize| le32(nonce, i * 4);
  let initial = [
    SIGMA[0], k(0), k(1), k(2), k(3), SIGMA[1], n(0), n(1), counter as u32,
    (counter >> 32) as u32, SIGMA[2], k(4), k(5), k(6), k(7), SIGMA[3],
  ];
  let mut x = initial;
  salsa20_rounds(&mut x);
  let mut out = [0u8; 64];
  for i in 0..16 {
    out[i * 4..i * 4 + 4].copy_from_slice(&x[i].wrapping_add(initial[i]).to_le_bytes());
  }
  out
}

fn salsa20_rounds(x: &mut [u32; 16]) {
  fn rotl(v: u32, n: u32) -> u32 {
    v.rotate_left(n)
  }
  for _ in 0..10 {
    x[4] ^= rotl(x[0].wrapping_add(x[12]), 7);
    x[8] ^= rotl(x[4].wrapping_add(x[0]), 9);
    x[12] ^= rotl(x[8].wrapping_add(x[4]), 13);
    x[0] ^= rotl(x[12].wrapping_add(x[8]), 18);
    x[9] ^= rotl(x[5].wrapping_add(x[1]), 7);
    x[13] ^= rotl(x[9].wrapping_add(x[5]), 9);
    x[1] ^= rotl(x[13].wrapping_add(x[9]), 13);
    x[5] ^= rotl(x[1].wrapping_add(x[13]), 18);
    x[14] ^= rotl(x[10].wrapping_add(x[6]), 7);
    x[2] ^= rotl(x[14].wrapping_add(x[10]), 9);
    x[6] ^= rotl(x[2].wrapping_add(x[14]), 13);
    x[10] ^= rotl(x[6].wrapping_add(x[2]), 18);
    x[3] ^= rotl(x[15].wrapping_add(x[11]), 7);
    x[7] ^= rotl(x[3].wrapping_add(x[15]), 9);
    x[11] ^= rotl(x[7].wrapping_add(x[3]), 13);
    x[15] ^= rotl(x[11].wrapping_add(x[7]), 18);

    x[1] ^= rotl(x[0].wrapping_add(x[3]), 7);
    x[2] ^= rotl(x[1].wrapping_add(x[0]), 9);
    x[3] ^= rotl(x[2].wrapping_add(x[1]), 13);
    x[0] ^= rotl(x[3].wrapping_add(x[2]), 18);
    x[6] ^= rotl(x[5].wrapping_add(x[4]), 7);
    x[7] ^= rotl(x[6].wrapping_add(x[5]), 9);
    x[4] ^= rotl(x[7].wrapping_add(x[6]), 13);
    x[5] ^= rotl(x[4].wrapping_add(x[7]), 18);
    x[11] ^= rotl(x[10].wrapping_add(x[9]), 7);
    x[8] ^= rotl(x[11].wrapping_add(x[10]), 9);
    x[9] ^= rotl(x[8].wrapping_add(x[11]), 13);
    x[10] ^= rotl(x[9].wrapping_add(x[8]), 18);
    x[12] ^= rotl(x[15].wrapping_add(x[14]), 7);
    x[13] ^= rotl(x[12].wrapping_add(x[15]), 9);
    x[14] ^= rotl(x[13].wrapping_add(x[12]), 13);
    x[15] ^= rotl(x[14].wrapping_add(x[13]), 18);
  }
}

fn secretbox(key: &[u8; 32], nonce: &[u8; 24], message: &[u8]) -> Vec<u8> {
  let nonce16: [u8; 16] = nonce[..16].try_into().unwrap_or([0u8; 16]);
  let salsa_nonce: [u8; 8] = nonce[16..24].try_into().unwrap_or([0u8; 8]);
  let subkey = hsalsa20(key, &nonce16);
  let block0 = salsa20_block(&subkey, &salsa_nonce, 0);
  let mac_key: [u8; 32] = block0[..32].try_into().unwrap_or([0u8; 32]);
  let mut ciphertext = Vec::with_capacity(message.len());
  let mut counter = 0u64;
  let mut offset = 0usize;
  while offset < message.len() {
    let block = if counter == 0 {
      block0
    } else {
      salsa20_block(&subkey, &salsa_nonce, counter)
    };
    let start = if counter == 0 { 32 } else { 0 };
    let take = (64 - start).min(message.len() - offset);
    for i in 0..take {
      ciphertext.push(message[offset + i] ^ block[start + i]);
    }
    offset += take;
    counter += 1;
  }
  let mut mac = Poly1305::new((&mac_key).into());
  mac.update_padded(&ciphertext);
  let tag = mac.finalize();
  let mut out = Vec::with_capacity(16 + ciphertext.len());
  out.extend_from_slice(tag.as_slice());
  out.extend_from_slice(&ciphertext);
  out
}

fn seal_box(message: &[u8], recipient_pk: &[u8; 32]) -> Result<Vec<u8>, String> {
  let ephemeral_sk = StaticSecret::random_from_rng(OsRng);
  let ephemeral_pk = PublicKey::from(&ephemeral_sk);
  let recipient = PublicKey::from(*recipient_pk);
  let shared = ephemeral_sk.diffie_hellman(&recipient);
  let beforenm = hsalsa20(shared.as_bytes(), &[0u8; 16]);
  let mut hasher = Blake2bVar::new(24).map_err(|e| e.to_string())?;
  hasher.update(ephemeral_pk.as_bytes());
  hasher.update(recipient_pk);
  let mut nonce = [0u8; 24];
  hasher
    .finalize_variable(&mut nonce)
    .map_err(|e| e.to_string())?;
  let boxed = secretbox(&beforenm, &nonce, message);
  let mut out = Vec::with_capacity(32 + boxed.len());
  out.extend_from_slice(ephemeral_pk.as_bytes());
  out.extend_from_slice(&boxed);
  Ok(out)
}

pub(crate) fn seal_password(password: &str, key_id: i64, public_key_raw: &str) -> Result<String, String> {
  if password.is_empty() {
    return Err("密码为空".to_string());
  }
  if !(0..=255).contains(&key_id) {
    return Err("password_encryption.key_id 越界".to_string());
  }
  let public_key = parse_public_key(public_key_raw)?;
  let aes_key: [u8; 32] = rand::random();
  let stamp = now_secs();
  let aad = stamp.to_string();
  let cipher = Aes256Gcm::new_from_slice(&aes_key).map_err(|e| e.to_string())?;
  let encrypted = cipher
    .encrypt(
      &[0u8; 12].into(),
      Payload {
        msg: password.as_bytes(),
        aad: aad.as_bytes(),
      },
    )
    .map_err(|e| e.to_string())?;
  if encrypted.len() < 16 {
    return Err("密码信封加密失败".to_string());
  }
  let tag = &encrypted[encrypted.len() - 16..];
  let ciphertext = &encrypted[..encrypted.len() - 16];
  let sealed_key = seal_box(&aes_key, &public_key)?;
  let mut envelope = Vec::new();
  envelope.push(1u8);
  envelope.push(key_id as u8);
  let key_len = sealed_key.len() as u16;
  envelope.extend_from_slice(&key_len.to_le_bytes());
  envelope.extend_from_slice(&sealed_key);
  envelope.extend_from_slice(tag);
  envelope.extend_from_slice(ciphertext);
  Ok(format!("#PWD_BROWSER:5:{stamp}:{}", B64.encode(envelope)))
}

fn json_bool_false(value: Option<&Value>) -> bool {
  match value {
    Some(Value::Bool(false)) => true,
    Some(Value::String(s)) => s.eq_ignore_ascii_case("false"),
    _ => false,
  }
}

fn value_string(v: Option<&Value>) -> String {
  match v {
    Some(Value::String(s)) => s.clone(),
    Some(Value::Number(n)) => n.to_string(),
    Some(Value::Bool(b)) => b.to_string(),
    _ => String::new(),
  }
}

fn api_headers(waterfall: &str, csrf: Option<&str>, caa: bool) -> Vec<(String, String)> {
  let mut h = vec![
    ("Accept".to_string(), "*/*".to_string()),
    ("Accept-Language".to_string(), ACCEPT_LANG.to_string()),
    ("Origin".to_string(), MUSE.to_string()),
    ("Referer".to_string(), format!("{MUSE}/")),
    ("Sec-Fetch-Site".to_string(), "same-origin".to_string()),
    ("Sec-Fetch-Mode".to_string(), "cors".to_string()),
    ("Sec-Fetch-Dest".to_string(), "empty".to_string()),
    ("User-Agent".to_string(), DESKTOP_UA.to_string()),
    ("sec-ch-ua".to_string(), SEC_CH_UA.to_string()),
    ("sec-ch-ua-mobile".to_string(), "?0".to_string()),
    ("sec-ch-ua-platform".to_string(), SEC_CH_UA_PLATFORM.to_string()),
    ("priority".to_string(), "u=1, i".to_string()),
    ("X-Hatch-Waterfall-Id".to_string(), waterfall.to_string()),
  ];
  if let Some(token) = csrf.filter(|s| !s.is_empty()) {
    h.push(("X-Hatch-CSRF-Token".to_string(), token.to_string()));
  }
  if caa {
    h.push((
      "X-Hatch-Caa-Reg-Entry-Point".to_string(),
      "login_home".to_string(),
    ));
  }
  h
}

async fn ensure_ufac(
  client: &Client,
  jar: &mut CookieJar,
  yescaptcha_key: &str,
  yescaptcha_base: &str,
  selfie: Option<&[u8]>,
) -> MuseLoginResult {
  let check = match auth_check(client, jar).await {
    Ok(r) => r,
    Err(e) => return MuseLoginResult::fail("auth_check", e),
  };
  if check.status == 200 {
    let j = parse_json(&check.text);
    if j.get("ok").and_then(Value::as_bool) == Some(true) {
      return MuseLoginResult::ok(
        jar.header_for(&Url::parse(MUSE).unwrap()),
        check.url,
      );
    }
    if value_string(j.get("type")) == "checkpointRequired"
      || !value_string(j.get("checkpoint_url")).is_empty()
      || !value_string(j.get("checkpointUrl")).is_empty()
    {
      let cp = value_string(j.get("checkpoint_url"));
      let cp = if cp.is_empty() {
        value_string(j.get("checkpointUrl"))
      } else {
        cp
      };
      return solve_checkpoint_flow(client, jar, &cp, yescaptcha_key, yescaptcha_base, selfie).await;
    }
  }
  if check.status == 401 {
    return MuseLoginResult::fail("auth_check", "会话失效（401）");
  }
  if check.status == 403 {
    let j = parse_json(&check.text);
    let t = value_string(j.get("type"));
    if t == "checkpointRequired"
      || j.get("checkpoint_url").is_some()
      || j.get("checkpointUrl").is_some()
    {
      let cp = value_string(j.get("checkpoint_url"));
      let cp = if cp.is_empty() {
        value_string(j.get("checkpointUrl"))
      } else {
        cp
      };
      return solve_checkpoint_flow(client, jar, &cp, yescaptcha_key, yescaptcha_base, selfie).await;
    }
    if t == "hatchAdmissionInvalidated" {
      return MuseLoginResult::fail(
        "access_verification",
        format!(
          "账号通过 2FA 后仍需年龄验证/绑信用卡: {}",
          value_string(j.get("reason"))
        ),
      );
    }
  }
  MuseLoginResult::fail("auth_check", format!("auth/check HTTP {}", check.status))
}

fn nav_headers(referer: &str, cross_site: bool) -> Vec<(String, String)> {
  let mut h = vec![
    (
      "Accept".to_string(),
      "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7".to_string(),
    ),
    ("User-Agent".to_string(), DESKTOP_UA.to_string()),
    ("accept-language".to_string(), ACCEPT_LANG.to_string()),
    ("sec-fetch-mode".to_string(), "navigate".to_string()),
    ("sec-fetch-user".to_string(), "?1".to_string()),
    ("sec-fetch-dest".to_string(), "document".to_string()),
    ("upgrade-insecure-requests".to_string(), "1".to_string()),
    ("sec-ch-ua".to_string(), SEC_CH_UA.to_string()),
    ("sec-ch-ua-mobile".to_string(), "?0".to_string()),
    ("sec-ch-ua-platform".to_string(), SEC_CH_UA_PLATFORM.to_string()),
    ("priority".to_string(), "u=0, i".to_string()),
  ];
  if !referer.is_empty() {
    h.push(("Referer".to_string(), referer.to_string()));
    h.push((
      "sec-fetch-site".to_string(),
      if cross_site { "cross-site" } else { "same-origin" }.to_string(),
    ));
  } else {
    h.push(("sec-fetch-site".to_string(), "none".to_string()));
  }
  h
}

fn is_aymh_host(host: &str) -> bool {
  matches!(
    host,
    "muse.ai"
      | "auth.muse.ai"
      | "auth.meta.com"
      | "www.facebook.com"
      | "facebook.com"
      | "www.instagram.com"
      | "instagram.com"
  )
}

/// Warm the browser-like session on the real home page before native auth.
/// The home page redirects through Meta's AYMH hosts and sets the HttpOnly
/// native-auth cookies, which `/api/auth/native/restart` requires.
async fn open_home(client: &Client, jar: &mut CookieJar) -> Result<Resp, String> {
  let mut url = format!("{MUSE}/");
  let mut prev_host: Option<String> = None;
  for _ in 0..12 {
    let parsed = Url::parse(&url).map_err(|e| format!("无效首页地址 {url}: {e}"))?;
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let headers = match &prev_host {
      None => nav_headers("", false),
      Some(prev) if *prev == host => nav_headers(MUSE, false),
      Some(_) => nav_headers(MUSE, true),
    };
    let resp = send_once(client, jar, Method::GET, &url, &headers, None, None).await?;
    if resp.status >= 300 && resp.status < 400 && !resp.location.is_empty() {
      let next = parsed
        .join(&resp.location)
        .map_err(|e| format!("无效首页重定向 {}: {e}", resp.location))?;
      let next_host = next.host_str().unwrap_or("").to_ascii_lowercase();
      if !is_aymh_host(&next_host) {
        return Err(format!("open-home 非预期重定向域: {next_host}"));
      }
      prev_host = Some(host);
      url = next.to_string();
      continue;
    }
    if resp.status != 200 {
      return Err(format!("open-home HTTP {}", resp.status));
    }
    let now_ms = SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .map(|d| d.as_millis())
      .unwrap_or(0);
    let fbp = format!(
      "fb.1.{now_ms}.{}",
      Uuid::new_v4().to_string().replace('-', "")
    );
    jar.set("wd", "1440x820", ".muse.ai", "/");
    jar.set("dpr", "2", ".muse.ai", "/");
    jar.set("_fbp", &fbp, ".muse.ai", "/");
    return Ok(resp);
  }
  Err("open-home 重定向次数过多".to_string())
}

async fn auth_check(client: &Client, jar: &mut CookieJar) -> Result<Resp, String> {
  let mut h = api_headers("", None, false);
  h.push(("Cache-Control".to_string(), "no-cache".to_string()));
  h.push(("Pragma".to_string(), "no-cache".to_string()));
  send_once(
    client,
    jar,
    Method::POST,
    &format!("{MUSE}/api/auth/check"),
    &h,
    None,
    None,
  )
  .await
}

fn extract_next_url(checkpoint_url: &str) -> String {
  let Ok(url) = Url::parse(checkpoint_url) else {
    return String::new();
  };
  for (k, v) in url.query_pairs() {
    if k == "next" {
      return v.into_owned();
    }
  }
  String::new()
}

async fn follow_get(
  client: &Client,
  jar: &mut CookieJar,
  url: &str,
  max_hops: usize,
) -> Result<Resp, String> {
  follow(
    client,
    jar,
    Method::GET,
    url,
    &nav_headers("", false),
    None,
    None,
    max_hops,
  )
  .await
}

async fn open_checkpoint_page(client: &Client, jar: &mut CookieJar) -> Result<Resp, String> {
  let start = format!("{MUSE}/api/oidc/start?checkpoint=1&return_to=%2F");
  let r4 = send_once(
    client,
    jar,
    Method::GET,
    &start,
    &nav_headers(MUSE, false),
    None,
    None,
  )
  .await?;
  if r4.location.is_empty() {
    return Err(format!("oidc/start HTTP {}", r4.status));
  }
  let loc4 = Url::parse(&r4.url)
    .map_err(|e| e.to_string())?
    .join(&r4.location)
    .map_err(|e| e.to_string())?;
  let r5 = send_once(
    client,
    jar,
    Method::GET,
    loc4.as_str(),
    &nav_headers(MUSE, true),
    None,
    None,
  )
  .await?;
  let loc5 = if r5.location.is_empty() {
    None
  } else {
    Some(
      Url::parse(&r5.url)
        .map_err(|e| e.to_string())?
        .join(&r5.location)
        .map_err(|e| e.to_string())?,
    )
  };
  if let Some(loc5) = loc5.as_ref() {
    if loc5.as_str().contains("checkpoints") {
      let page = follow(
        client,
        jar,
        Method::GET,
        loc5.as_str(),
        &nav_headers(MUSE, true),
        None,
        None,
        6,
      )
      .await?;
      if page.status != 200 {
        return Err(format!("checkpoint 页 HTTP {}", page.status));
      }
      return Ok(page);
    }
    if loc5.as_str().contains("force_reauth") {
      return Err("reauth".to_string());
    }
  }
  if r5.status == 200 {
    if r5.text.contains("state_hash") {
      return Ok(r5);
    }
    return Err("oidc HTTP 200 但页面没有 UFAC 状态".to_string());
  }
  if (300..400).contains(&r5.status) {
    return Err("oidc 重定向到非 checkpoint 页".to_string());
  }
  Err(format!("auth.meta.com/oidc HTTP {}", r5.status))
}

async fn solve_checkpoint_flow(
  client: &Client,
  jar: &mut CookieJar,
  _checkpoint_url: &str,
  yescaptcha_key: &str,
  yescaptcha_base: &str,
  selfie: Option<&[u8]>,
) -> MuseLoginResult {
  let page = match open_checkpoint_page(client, jar).await {
    Ok(r) => r,
    Err(e) => return MuseLoginResult::fail("checkpoint", e),
  };
  let cp = parse_checkpoint_page(&page.text);
  if !cp.ok {
    let h = &page.text;
    if h.contains("frl_credit_card")
      || h.contains("カードで本人確認")
      || h.contains("カードを追加")
      || h.contains("credit card")
    {
      return MuseLoginResult::fail("frl_credit_card", "账号进入绑信用卡/年龄验证");
    }
  }
  let solved = solve_checkpoint(client, jar, &page.text, &page.url, yescaptcha_key, yescaptcha_base, selfie).await;
  if !solved.ok {
    return solved;
  }
  let check = match auth_check(client, jar).await {
    Ok(r) => r,
    Err(e) => return MuseLoginResult::fail("auth_check", e),
  };
  if check.status == 200 {
    let j = parse_json(&check.text);
    if j.get("ok").and_then(Value::as_bool) == Some(true) {
      return MuseLoginResult::ok(jar.header_for(&Url::parse(MUSE).unwrap()), check.url);
    }
  }
  if check.status == 403 {
    let j = parse_json(&check.text);
    if value_string(j.get("type")) == "hatchAdmissionInvalidated" {
      return MuseLoginResult::fail(
        "access_verification",
        format!(
          "人机验证已通过，但账号仍需年龄验证/绑信用卡: {}",
          value_string(j.get("reason"))
        ),
      );
    }
    if value_string(j.get("type")) == "checkpointRequired" {
      return MuseLoginResult::fail("checkpoint", "人机验证已通过但 checkpoint 仍未清除");
    }
  }
  MuseLoginResult::fail("auth_check", format!("checkpoint 后 auth/check HTTP {}", check.status))
}

fn solve_checkpoint<'a>(
  client: &'a Client,
  jar: &'a mut CookieJar,
  page_html: &str,
  checkpoint_url: &str,
  yescaptcha_key: &str,
  yescaptcha_base: &str,
  selfie: Option<&[u8]>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = MuseLoginResult> + Send + 'a>> {
  let page = page_html.to_string();
  let cp_url = checkpoint_url.to_string();
  let yk = yescaptcha_key.to_string();
  let yb = yescaptcha_base.to_string();
  let selfie = selfie.map(|b| b.to_vec());
  Box::pin(async move {
    let cp = parse_checkpoint_page(&page);
    if !cp.ok {
      return MuseLoginResult::fail("parse", "读不到 UFAC 状态");
    }
    if cp.actor_id.is_empty() {
      return MuseLoginResult::fail("parse", "checkpoint 页缺少 actorID");
    }
    let mut ctx = build_context(&page);
    let mut state_hash = cp.state_hash.clone();
    let mut typename = cp.typename.clone();
    let mut persist = cp.persist.clone();
    let mut enrollment = cp.enrollment.clone();
    let mut variant = cp.variant.to_ascii_uppercase();
    let mut text_img = cp.text_img.clone();
    let client_id = cp.client_id.clone();
    let mut resume = extract_next_url(&cp_url);
    if resume.is_empty() {
      resume = cp.next_url.clone();
    }
    let mut mutation_id = 1i64;

    for _step in 0..14 {
      if state_hash == "completed_ui_state" {
        break;
      }
      if state_hash == "frl_credit_card" {
        return MuseLoginResult::fail("frl_credit_card", "账号进入绑信用卡/年龄验证");
      }
      let before = state_hash.clone();
      if state_hash == "intro_ui_state" || typename == "UFACIntroState" {
        let res = submit_action(
          client, jar, &mut ctx, &cp.actor_id, "PROCEED", mutation_id,
          "", "", None, None, &cp_url, None,
        ).await;
        mutation_id += 1;
        if !res.ok {
          return MuseLoginResult::fail(&state_hash, res.error);
        }
        apply_state(
          &mut state_hash, &mut typename, &mut persist, &mut enrollment, &mut variant,
          &mut text_img, &res,
        );
        if state_hash == before {
          return MuseLoginResult::fail(&state_hash, "PROCEED 后状态未推进");
        }
        continue;
      }
      if state_hash == "bot_captcha_challenge_ui_state" || typename == "UFACBotCaptchaState" {
        let mut passed = false;
        let mut last_err = String::new();
        if variant == "TEXT_CAPTCHA" || (variant.is_empty() && !text_img.is_empty()) {
          for _attempt in 0..3 {
            if text_img.is_empty() {
              last_err = "缺少文字验证码图片 URL".to_string();
              break;
            }
            let prev = text_img.clone();
            let image = match fetch_image(client, jar, &text_img).await {
              Ok(b) => b,
              Err(e) => {
                last_err = format!("下载图片验证码失败: {e}");
                break;
              }
            };
            let answer = match yescaptcha_image(&yk, &yb, client, &image, "https://auth.meta.com/").await {
              Ok(a) => a.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>(),
              Err(e) => {
                last_err = format!("图片验证码识别失败: {e}");
                break;
              }
            };
            if answer.is_empty() {
              last_err = "YesCaptcha 返回空答案".to_string();
              break;
            }
            let res = submit_action(
              client, jar, &mut ctx, &cp.actor_id, "SUBMIT_BOT_CAPTCHA_RESPONSE", mutation_id,
              &persist, &answer, None, None, &cp_url, None,
            ).await;
            mutation_id += 1;
            if !res.ok {
              return MuseLoginResult::fail(&state_hash, res.error);
            }
            apply_state(
              &mut state_hash, &mut typename, &mut persist, &mut enrollment, &mut variant,
              &mut text_img, &res,
            );
            if state_hash != before || (!variant.is_empty() && variant != "TEXT_CAPTCHA") {
              passed = true;
              break;
            }
            if text_img.is_empty() || text_img == prev {
              let refresh = submit_action(
                client, jar, &mut ctx, &cp.actor_id, "REFRESH_UI", mutation_id,
                "", "", None, None, &cp_url, None,
              ).await;
              mutation_id += 1;
              if refresh.ok {
                apply_state(
                  &mut state_hash, &mut typename, &mut persist, &mut enrollment, &mut variant,
                  &mut text_img, &refresh,
                );
              }
            }
          }
        } else {
          match yescaptcha_recaptcha(&yk, &yb, client, DEFAULT_RECAPTCHA_REFERER, DEFAULT_RECAPTCHA_SITE_KEY).await {
            Ok(token) => {
              let res = submit_action(
                client, jar, &mut ctx, &cp.actor_id, "SUBMIT_BOT_CAPTCHA_RESPONSE", mutation_id,
                &persist, &token, None, None, &cp_url, None,
              ).await;
              mutation_id += 1;
              if !res.ok {
                return MuseLoginResult::fail(&state_hash, res.error);
              }
              apply_state(
                &mut state_hash, &mut typename, &mut persist, &mut enrollment, &mut variant,
                &mut text_img, &res,
              );
              passed = state_hash != before;
            }
            Err(e) => last_err = format!("reCAPTCHA 识别失败: {e}"),
          }
        }
        if !passed {
          return MuseLoginResult::fail(
            &state_hash,
            if last_err.is_empty() { "人机验证未通过".to_string() } else { last_err },
          );
        }
        continue;
      }
      if state_hash == "image_upload_challenge_ui_state" || typename == "UFACImageUploadChallengeState" {
        let Some(bytes) = selfie.as_deref() else {
          return MuseLoginResult::fail(&state_hash, "该 checkpoint 要求自拍上传，请先选择自拍图");
        };
        if bytes.is_empty() {
          return MuseLoginResult::fail(&state_hash, "该 checkpoint 要求自拍上传，请先选择自拍图");
        }
        let enroll_ctx = if client_id.is_empty() || client_id == "__UFAC_CLIENT__" {
          None
        } else {
          Some(client_id.as_str())
        };
        let res = submit_action(
          client, jar, &mut ctx, &cp.actor_id, "UPLOAD_IMAGE", mutation_id,
          "", "", Some("uploadedFile"), Some((bytes, "selfie.jpg", "image/jpeg")),
          &cp_url, enroll_ctx,
        ).await;
        mutation_id += 1;
        if !res.ok {
          return MuseLoginResult::fail(&state_hash, res.error);
        }
        apply_state(
          &mut state_hash, &mut typename, &mut persist, &mut enrollment, &mut variant,
          &mut text_img, &res,
        );
        if state_hash == before {
          return MuseLoginResult::fail(&state_hash, "自拍上传后状态未推进");
        }
        continue;
      }
      if state_hash == "awaiting_review_ui_state" || typename == "UFACAwaitingReviewState" {
        if enrollment.is_empty() {
          return MuseLoginResult::fail(&state_hash, "缺少 enrollment_id");
        }
        let poll = poll_until_cleared(client, jar, &mut ctx, &cp.actor_id, &enrollment, &cp_url).await;
        if poll.ok {
          state_hash = "completed_ui_state".to_string();
          break;
        }
        if !poll.other_state.is_empty() {
          state_hash = poll.other_state;
          continue;
        }
        return MuseLoginResult::fail(
          &state_hash,
          if poll.error.is_empty() { "审核轮询未完成".to_string() } else { poll.error },
        );
      }
      return MuseLoginResult::fail(
        &state_hash,
        format!("未知 checkpoint 阶段: {}", if state_hash.is_empty() { typename.clone() } else { state_hash.clone() }),
      );
    }
    if state_hash != "completed_ui_state" {
      return MuseLoginResult::fail(&state_hash, "checkpoint 状态机未完成");
    }
    if resume.is_empty() {
      return MuseLoginResult::fail(&state_hash, "缺少 next 恢复链接");
    }
    match follow_get(client, jar, &resume, 15).await {
      Ok(r) if (200..400).contains(&r.status) => {
        MuseLoginResult::ok(jar.header_for(&Url::parse(MUSE).unwrap()), r.url)
      }
      Ok(r) => MuseLoginResult::fail(&state_hash, format!("跟随恢复链失败: HTTP {}", r.status)),
      Err(e) => MuseLoginResult::fail(&state_hash, format!("跟随恢复链失败: {e}")),
    }
  })
}

struct Checkpoint {
  ok: bool,
  state_hash: String,
  typename: String,
  actor_id: String,
  persist: String,
  variant: String,
  text_img: String,
  enrollment: String,
  client_id: String,
  next_url: String,
}

struct Ctx {
  lsd: String,
  dtsg: String,
  rev: String,
  hs: String,
  hsi: String,
  spin_r: String,
  spin_b: String,
  spin_t: String,
  comet: String,
  s: String,
  dyn_s: String,
  csr: String,
  req_seq: i32,
}

fn grab(text: &str, pattern: &str) -> String {
  Regex::new(pattern)
    .ok()
    .and_then(|re| re.captures(text))
    .and_then(|c| c.get(1))
    .map(|m| m.as_str().to_string())
    .unwrap_or_default()
}

fn json_unescape(raw: &str) -> String {
  serde_json::from_str::<String>(&format!("\"{raw}\""))
    .unwrap_or_else(|_| raw.to_string())
}

fn parse_checkpoint_page(html: &str) -> Checkpoint {
  let state_hash = grab(html, r#""state_hash"\s*:\s*"([A-Za-z0-9_]+)""#);
  let typename = grab(
    html,
    r#""__typename"\s*:\s*"(UFACIntroState|UFACBotCaptchaState|UFACImageUploadChallengeState|UFACAwaitingReviewState)""#,
  );
  let actor_id = grab(html, r#""actorID"\s*:\s*"(\d+)""#);
  let persist = grab(html, r#""captcha_persist_data"\s*:\s*"([^"]+)""#);
  let enrollment = grab(html, r#""enrollment_id"\s*:\s*"(\d+)""#);
  let client_id = grab(
    html,
    r#"(?s)"ufac_client"\s*:\s*\{[^{}]{0,200}?"id"\s*:\s*"([^"]+)""#,
  );
  let variant = grab(html, r#""captcha_variant"\s*:\s*"([A-Za-z0-9_]+)""#);
  let raw_img = grab(html, r#""text_captcha_image_url"\s*:\s*"((?:[^"\\]|\\.)*)""#);
  let text_img = if raw_img.is_empty() { String::new() } else { json_unescape(&raw_img) };
  let mut next_url = String::new();
  if let Ok(re) = Regex::new(r#""next"\s*:\s*"((?:[^"\\]|\\.)*)""#) {
    for cap in re.captures_iter(html) {
      if let Some(m) = cap.get(1) {
        let s = json_unescape(m.as_str());
        if s.contains("auth.meta.com") && s.contains("recover") {
          next_url = s;
          break;
        }
      }
    }
  }
  Checkpoint {
    ok: (!state_hash.is_empty() || !typename.is_empty()) && html.contains("ufac_client"),
    state_hash,
    typename,
    actor_id,
    persist,
    variant,
    text_img,
    enrollment,
    client_id,
    next_url,
  }
}

fn b36(n: usize) -> String {
  const CHARS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
  let mut out = String::new();
  for _ in 0..n {
    let idx = rand::random::<u8>() as usize % CHARS.len();
    out.push(CHARS[idx] as char);
  }
  out
}

fn jazoest(token: &str) -> String {
  let sum: i32 = token.chars().map(|c| c as i32).sum();
  format!("2{}", sum % 10000)
}

fn next_req(ctx: &mut Ctx) -> String {
  const CHARS: &[u8] = b"123456789abcdefghijklmnopqrstuvwxyz";
  let seq = (ctx.req_seq.abs() % 35) as usize;
  ctx.req_seq += 1;
  (CHARS[seq] as char).to_string()
}

fn build_context(html: &str) -> Ctx {
  let mut lsd = grab(html, r#"\["LSD",\[\],\{"token":"([^"]+)""#);
  if lsd.is_empty() {
    lsd = grab(html, r#"(?s)"LSD".{0,160}?"token"\s*:\s*"([^"]+)""#);
  }
  let mut dtsg = grab(html, r#"\["DTSGInitialData",\[\],\{"token":"([^"]+)""#);
  if dtsg.is_empty() {
    dtsg = grab(
      html,
      r#"(?s)"DTSGInitialData"[^{}]{0,40}?\{[^{}]{0,200}?"token"\s*:\s*"([^"]+)""#,
    );
  }
  let mut rev = grab(html, r#""server_revision":(\d+)"#);
  if rev.is_empty() {
    rev = "1058561571".to_string();
  }
  let hs = grab(html, r#""haste_session":"([^"]+)""#);
  let hsi = grab(html, r#""hsi":"(\d+)""#);
  let mut spin_r = grab(html, r#""__spin_r":(\d+)"#);
  if spin_r.is_empty() {
    spin_r = rev.clone();
  }
  let mut spin_b = grab(html, r#""__spin_b":"([^"]+)""#);
  if spin_b.is_empty() {
    spin_b = "trunk".to_string();
  }
  let mut spin_t = grab(html, r#""__spin_t":(\d+)"#);
  if spin_t.is_empty() {
    spin_t = now_secs().to_string();
  }
  let mut comet = grab(html, r#""comet_env":(\d+)"#);
  if comet.is_empty() {
    comet = "33".to_string();
  }
  let s = format!("{}:{}:{}", b36(6), b36(6), b36(6));
  let mut dyn_s = grab(html, r#""__dyn"\s*:\s*"([^"]*)""#);
  if dyn_s.is_empty() {
    dyn_s = DEFAULT_DYN.to_string();
  }
  let csr = grab(html, r#""__csr"\s*:\s*"([^"]*)""#);
  Ctx {
    lsd,
    dtsg,
    rev,
    hs,
    hsi,
    spin_r,
    spin_b,
    spin_t,
    comet,
    s,
    dyn_s,
    csr,
    req_seq: 0,
  }
}

fn graphql_fields(
  ctx: &mut Ctx,
  actor_id: &str,
  variables: &str,
  doc_id: &str,
  friendly: &str,
) -> Vec<(String, String)> {
  let mut f = Vec::new();
  let req = next_req(ctx);
  f.push(("__user".to_string(), "0".to_string()));
  f.push(("__a".to_string(), "1".to_string()));
  f.push(("__req".to_string(), req));
  f.push(("__hs".to_string(), ctx.hs.clone()));
  f.push(("dpr".to_string(), "1".to_string()));
  f.push(("__ccg".to_string(), "EXCELLENT".to_string()));
  f.push(("__rev".to_string(), ctx.rev.clone()));
  f.push(("__s".to_string(), ctx.s.clone()));
  f.push(("__hsi".to_string(), ctx.hsi.clone()));
  f.push(("__dyn".to_string(), ctx.dyn_s.clone()));
  f.push(("__csr".to_string(), ctx.csr.clone()));
  f.push(("__hsdp".to_string(), String::new()));
  f.push(("__hblp".to_string(), String::new()));
  f.push(("__sjsp".to_string(), String::new()));
  f.push(("__comet_req".to_string(), ctx.comet.clone()));
  f.push(("__spin_r".to_string(), ctx.spin_r.clone()));
  f.push(("__spin_b".to_string(), ctx.spin_b.clone()));
  f.push(("__spin_t".to_string(), ctx.spin_t.clone()));
  f.push(("__jssesw".to_string(), "1".to_string()));
  f.push(("av".to_string(), actor_id.to_string()));
  f.push(("fb_dtsg".to_string(), ctx.dtsg.clone()));
  f.push(("jazoest".to_string(), jazoest(&ctx.dtsg)));
  f.push(("lsd".to_string(), ctx.lsd.clone()));
  f.push(("fb_api_caller_class".to_string(), "RelayModern".to_string()));
  f.push(("fb_api_req_friendly_name".to_string(), friendly.to_string()));
  f.push(("server_timestamps".to_string(), "true".to_string()));
  f.push(("variables".to_string(), variables.to_string()));
  f.push(("doc_id".to_string(), doc_id.to_string()));
  f
}

fn multipart(fields: &[(String, String)], upload: Option<(&str, &[u8], &str, &str)>) -> (Vec<u8>, String) {
  let boundary = format!("----WebKitFormBoundary{}", b36(16));
  let mut out = Vec::new();
  for (k, v) in fields {
    out.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n").as_bytes());
    out.extend_from_slice(v.as_bytes());
    out.extend_from_slice(b"\r\n");
  }
  if let Some((field, data, filename, ctype)) = upload {
    out.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\nContent-Type: {ctype}\r\n\r\n").as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
  }
  out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
  (out, format!("multipart/form-data; boundary={boundary}"))
}

async fn post_graphql(
  client: &Client,
  jar: &mut CookieJar,
  ctx: &mut Ctx,
  fields: &[(String, String)],
  referer: &str,
  upload: Option<(&str, &[u8], &str, &str)>,
  urlencoded: bool,
) -> Result<Resp, String> {
  let mut headers = vec![
    ("Accept".to_string(), "*/*".to_string()),
    ("Origin".to_string(), AUTH.to_string()),
    (
      "Referer".to_string(),
      if referer.is_empty() { format!("{AUTH}/") } else { referer.to_string() },
    ),
    ("x-fb-lsd".to_string(), ctx.lsd.clone()),
    ("x-asbd-id".to_string(), ASBD_ID.to_string()),
    ("x-fb-entry-nonce".to_string(), b36(8)),
    ("priority".to_string(), "u=1, i".to_string()),
    ("accept-language".to_string(), ACCEPT_LANG.to_string()),
    ("sec-fetch-site".to_string(), "same-origin".to_string()),
    ("sec-fetch-mode".to_string(), "cors".to_string()),
    ("sec-fetch-dest".to_string(), "empty".to_string()),
    ("User-Agent".to_string(), DESKTOP_UA.to_string()),
  ];
  let url = if urlencoded {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in fields {
      ser.append_pair(k, v);
    }
    (ser.finish().into_bytes(), GRAPHQL.to_string(), "application/x-www-form-urlencoded".to_string())
  } else {
    let (body, content_type) = multipart(fields, upload);
    let get = |name: &str| fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or("");
    let url = format!(
      "{GRAPHQL}?fb_dtsg={}&jazoest={}&lsd={}",
      url::form_urlencoded::byte_serialize(get("fb_dtsg").as_bytes()).collect::<String>(),
      url::form_urlencoded::byte_serialize(get("jazoest").as_bytes()).collect::<String>(),
      url::form_urlencoded::byte_serialize(ctx.lsd.as_bytes()).collect::<String>()
    );
    (body, url, content_type)
  };
  headers.push(("Content-Type".to_string(), url.2.clone()));
  send_once(client, jar, Method::POST, &url.1, &headers, Some(url.0), Some(&url.2)).await
}

struct SubmitResult {
  ok: bool,
  error: String,
  state_hash: String,
  typename: String,
  state: Value,
}

fn apply_state(
  state_hash: &mut String,
  typename: &mut String,
  persist: &mut String,
  enrollment: &mut String,
  variant: &mut String,
  text_img: &mut String,
  res: &SubmitResult,
) {
  if !res.state_hash.is_empty() {
    *state_hash = res.state_hash.clone();
  }
  if !res.typename.is_empty() {
    *typename = res.typename.clone();
  }
  if let Some(st) = res.state.as_object() {
    if let Some(v) = st.get("captcha_variant").and_then(Value::as_str) {
      if !v.is_empty() {
        *variant = v.to_ascii_uppercase();
      }
    }
    if let Some(v) = st.get("text_captcha_image_url").and_then(Value::as_str) {
      if !v.is_empty() {
        *text_img = v.to_string();
      }
    }
    if let Some(v) = st.get("captcha_persist_data").and_then(Value::as_str) {
      if !v.is_empty() {
        *persist = v.to_string();
      } else if state_hash.as_str() != "bot_captcha_challenge_ui_state" {
        persist.clear();
      }
    }
    let mut enroll = st.get("enrollment_id").and_then(Value::as_str).unwrap_or("").to_string();
    if enroll.is_empty() {
      enroll = st
        .get("awaiting_review_state_renderer")
        .and_then(|v| v.get("enrollment_id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    }
    if !enroll.is_empty() {
      *enrollment = enroll;
    }
  }
}

#[allow(clippy::too_many_arguments)]
async fn submit_action(
  client: &Client,
  jar: &mut CookieJar,
  ctx: &mut Ctx,
  actor_id: &str,
  action: &str,
  mutation_id: i64,
  persist: &str,
  captcha: &str,
  upload_field: Option<&str>,
  upload: Option<(&[u8], &str, &str)>,
  referer: &str,
  enrollment_id: Option<&str>,
) -> SubmitResult {
  let mut input = serde_json::Map::new();
  input.insert("actor_id".to_string(), json!(actor_id));
  input.insert("client_mutation_id".to_string(), json!(mutation_id.to_string()));
  input.insert("action".to_string(), json!(action));
  if !persist.is_empty() {
    input.insert("bot_captcha_persist_data".to_string(), json!(persist));
  }
  if !captcha.is_empty() {
    input.insert("bot_captcha_response".to_string(), json!(captcha));
  }
  if let Some(field) = upload_field.filter(|s| !s.is_empty()) {
    input.insert("uploaded_image_file".to_string(), json!(field));
  }
  input.insert("caller".to_string(), Value::Null);
  input.insert(
    "enrollment_id".to_string(),
    match enrollment_id.filter(|s| !s.is_empty()) {
      Some(v) => json!(v),
      None => Value::Null,
    },
  );
  let vars = json!({
    "input": Value::Object(input),
    "scale": 1
  })
  .to_string();
  let fields = graphql_fields(ctx, actor_id, &vars, DOC_SUBMIT, FRIENDLY_SUBMIT);
  let upload_arg = upload.map(|(data, filename, ctype)| {
    (upload_field.unwrap_or("uploadedFile"), data, filename, ctype)
  });
  let resp = match post_graphql(client, jar, ctx, &fields, referer, upload_arg, false).await {
    Ok(r) => r,
    Err(e) => {
      return SubmitResult {
        ok: false,
        error: e,
        state_hash: String::new(),
        typename: String::new(),
        state: Value::Null,
      }
    }
  };
  let data = parse_json(&resp.text);
  if let Some(errs) = data.get("errors").and_then(Value::as_array) {
    if let Some(first) = errs.first() {
      let msg = first
        .get("message")
        .or_else(|| first.get("summary"))
        .and_then(Value::as_str)
        .unwrap_or("GraphQL error");
      return SubmitResult {
        ok: false,
        error: msg.to_string(),
        state_hash: String::new(),
        typename: String::new(),
        state: Value::Null,
      };
    }
  }
  let Some(uc) = data
    .get("data")
    .and_then(|d| d.get("ufac_client_submit_action"))
    .and_then(|a| a.get("ufac_client"))
  else {
    return SubmitResult {
      ok: false,
      error: format!("HTTP {} 响应没有 ufac_client", resp.status),
      state_hash: String::new(),
      typename: String::new(),
      state: Value::Null,
    };
  };
  let state_hash = uc.get("state_hash").and_then(Value::as_str).unwrap_or("").to_string();
  let state = uc.get("state").cloned().unwrap_or(Value::Null);
  let typename = state.get("__typename").and_then(Value::as_str).unwrap_or("").to_string();
  SubmitResult {
    ok: true,
    error: String::new(),
    state_hash,
    typename,
    state,
  }
}

struct PollResult {
  ok: bool,
  error: String,
  other_state: String,
}

async fn poll_until_cleared(
  client: &Client,
  jar: &mut CookieJar,
  ctx: &mut Ctx,
  actor_id: &str,
  enrollment_id: &str,
  referer: &str,
) -> PollResult {
  let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
  let mut null_streak = 0;
  while tokio::time::Instant::now() < deadline {
    let vars = json!({"enrollmentId": enrollment_id, "polling": true}).to_string();
    let fields = graphql_fields(ctx, actor_id, &vars, DOC_POLL, FRIENDLY_POLL);
    let resp = match post_graphql(client, jar, ctx, &fields, referer, None, true).await {
      Ok(r) => r,
      Err(e) => return PollResult { ok: false, error: e, other_state: String::new() },
    };
    let data = parse_json(&resp.text);
    if let Some(errs) = data.get("errors").and_then(Value::as_array) {
      if let Some(first) = errs.first() {
        let msg = first
          .get("message")
          .or_else(|| first.get("summary"))
          .and_then(Value::as_str)
          .unwrap_or("GraphQL error");
        return PollResult { ok: false, error: msg.to_string(), other_state: String::new() };
      }
    }
    let uc = data.get("data").and_then(|d| d.get("ufac_client"));
    if let Some(uc) = uc {
      null_streak = 0;
      let sh = uc.get("state_hash").and_then(Value::as_str).unwrap_or("");
      if sh == "completed_ui_state" {
        return PollResult { ok: true, error: String::new(), other_state: String::new() };
      }
      if !sh.is_empty() && sh != "awaiting_review_ui_state" {
        return PollResult { ok: false, error: String::new(), other_state: sh.to_string() };
      }
    } else {
      null_streak += 1;
      if null_streak >= 8 {
        return PollResult { ok: false, error: "ufac_client_null_repeated".to_string(), other_state: String::new() };
      }
    }
    sleep(Duration::from_secs(1)).await;
  }
  PollResult { ok: false, error: "poll timeout 180s".to_string(), other_state: String::new() }
}

async fn fetch_image(client: &Client, jar: &mut CookieJar, url: &str) -> Result<Vec<u8>, String> {
  let h = vec![
    ("Accept".to_string(), "image/*".to_string()),
    ("Referer".to_string(), format!("{AUTH}/")),
    ("User-Agent".to_string(), DESKTOP_UA.to_string()),
  ];
  let r = send_once(client, jar, Method::GET, url, &h, None, None).await?;
  if r.status != 200 || r.body.is_empty() {
    return Err(format!("下载验证码图片 HTTP {}", r.status));
  }
  Ok(r.body)
}

async fn yescaptcha_create(
  key: &str,
  base: &str,
  client: &Client,
  task: Value,
) -> Result<String, String> {
  if key.trim().is_empty() {
    return Err("YesCaptcha clientKey 未配置".to_string());
  }
  let url = format!("{}/createTask", base.trim_end_matches('/'));
  let body = json!({"clientKey": key, "task": task});
  let r = client
    .post(&url)
    .json(&body)
    .header("Accept", "application/json")
    .header("User-Agent", "MuseLauncher")
    .send()
    .await
    .map_err(|e| format!("YesCaptcha 请求失败: {e}"))?;
  let status = r.status().as_u16();
  let text = r.text().await.map_err(|e| e.to_string())?;
  let j = parse_json(&text);
  if j.get("errorId").and_then(Value::as_i64).unwrap_or(0) != 0 {
    return Err(format!(
      "YesCaptcha 错误: {} {}",
      value_string(j.get("errorCode")),
      value_string(j.get("errorDescription"))
    ));
  }
  if status >= 400 {
    return Err(format!("YesCaptcha HTTP {status}"));
  }
  let task_id = value_string(j.get("taskId"));
  if task_id.is_empty() {
    return Err("YesCaptcha createTask 未返回 taskId".to_string());
  }
  Ok(task_id)
}

async fn yescaptcha_result(
  key: &str,
  base: &str,
  client: &Client,
  task_id: &str,
) -> Result<Option<Value>, String> {
  let url = format!("{}/getTaskResult", base.trim_end_matches('/'));
  let body = json!({"clientKey": key, "taskId": task_id});
  let r = client
    .post(&url)
    .json(&body)
    .header("Accept", "application/json")
    .header("User-Agent", "MuseLauncher")
    .send()
    .await
    .map_err(|e| format!("YesCaptcha 查询失败: {e}"))?;
  let text = r.text().await.map_err(|e| e.to_string())?;
  let j = parse_json(&text);
  if j.get("errorId").and_then(Value::as_i64).unwrap_or(0) != 0 {
    return Err(format!(
      "YesCaptcha 错误: {} {}",
      value_string(j.get("errorCode")),
      value_string(j.get("errorDescription"))
    ));
  }
  if value_string(j.get("status")).eq_ignore_ascii_case("ready") {
    Ok(Some(j.get("solution").cloned().unwrap_or(Value::Null)))
  } else {
    Ok(None)
  }
}

async fn yescaptcha_image(
  key: &str,
  base: &str,
  client: &Client,
  image: &[u8],
  website_url: &str,
) -> Result<String, String> {
  let task = json!({
    "type": "ImageToTextTask",
    "body": B64.encode(image),
    "websiteURL": website_url
  });
  let task_id = yescaptcha_create(key, base, client, task).await?;
  let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
  while tokio::time::Instant::now() < deadline {
    if let Some(solution) = yescaptcha_result(key, base, client, &task_id).await? {
      let text = value_string(solution.get("text"));
      if text.is_empty() {
        return Err("YesCaptcha 图片任务缺少 solution.text".to_string());
      }
      return Ok(text);
    }
    sleep(Duration::from_millis(1500)).await;
  }
  Err("YesCaptcha 图片任务超时".to_string())
}

async fn yescaptcha_recaptcha(
  key: &str,
  base: &str,
  client: &Client,
  website_url: &str,
  website_key: &str,
) -> Result<String, String> {
  let task = json!({
    "type": "NoCaptchaTaskProxyless",
    "websiteURL": website_url,
    "websiteKey": website_key
  });
  let task_id = yescaptcha_create(key, base, client, task).await?;
  let deadline = tokio::time::Instant::now() + Duration::from_secs(150);
  while tokio::time::Instant::now() < deadline {
    if let Some(solution) = yescaptcha_result(key, base, client, &task_id).await? {
      let token = value_string(solution.get("gRecaptchaResponse"));
      if token.is_empty() {
        return Err("YesCaptcha reCAPTCHA 任务缺少 token".to_string());
      }
      return Ok(token);
    }
    sleep(Duration::from_millis(3000)).await;
  }
  Err("YesCaptcha reCAPTCHA 任务超时".to_string())
}

/// Log in to Muse with email + password + TOTP.
pub async fn login_muse_2fa(
  proxy_url: Option<&Url>,
  email: &str,
  password: &str,
  totp_secret: &str,
  yescaptcha_key: &str,
  yescaptcha_base: &str,
  selfie: Option<&[u8]>,
) -> MuseLoginResult {
  let first = login_muse_2fa_once(
    proxy_url,
    email,
    password,
    totp_secret,
    yescaptcha_key,
    yescaptcha_base,
    selfie,
  )
  .await;
  if !first.ok && first.stage == "checkpoint" && first.error == "reauth" {
    sleep(Duration::from_millis(600)).await;
    return login_muse_2fa_once(
      proxy_url,
      email,
      password,
      totp_secret,
      yescaptcha_key,
      yescaptcha_base,
      selfie,
    )
    .await;
  }
  first
}

/// One fresh-session attempt. `login_muse_2fa` retries this once when Meta
/// rejects the freshly bootstrapped session at checkpoint time with
/// `force_reauth`.
async fn login_muse_2fa_once(
  proxy_url: Option<&Url>,
  email: &str,
  password: &str,
  totp_secret: &str,
  yescaptcha_key: &str,
  yescaptcha_base: &str,
  selfie: Option<&[u8]>,
) -> MuseLoginResult {
  let email = email.trim();
  if email.is_empty() || password.is_empty() || totp_secret.trim().is_empty() {
    return MuseLoginResult::fail("input", "邮箱、密码、2FA Secret 均不能为空");
  }
  let client = match build_client(proxy_url, 45) {
    Ok(c) => c,
    Err(e) => return MuseLoginResult::fail("client", e),
  };
  let mut jar = CookieJar::default();
  let waterfall = Uuid::new_v4().to_string();
  // Like the browser, load the real home page first. This follows the AYMH
  // redirect chain and seeds the HttpOnly native-auth cookies that
  // `/api/auth/native/restart` requires.
  let preflight = match open_home(&client, &mut jar).await {
    Ok(r) => r,
    Err(e) => return MuseLoginResult::fail("bootstrap_init", e),
  };
  let home_referer = if preflight.url.is_empty() {
    format!("{MUSE}/")
  } else {
    preflight.url.clone()
  };
  let mut base_headers = api_headers(&waterfall, None, false);
  for header in &mut base_headers {
    if header.0.eq_ignore_ascii_case("referer") {
      header.1 = home_referer.clone();
    }
  }

  let restart = match post_json(
    &client,
    &mut jar,
    &format!("{MUSE}/api/auth/native/restart"),
    &base_headers,
    &json!({"resume": false}),
  )
  .await
  {
    Ok(r) => r,
    Err(e) => return MuseLoginResult::fail("restart", e),
  };
  if restart.status >= 400 {
    return MuseLoginResult::fail(
      "restart",
      format!(
        "HTTP {}: {}",
        restart.status,
        restart.text.chars().take(200).collect::<String>()
      ),
    );
  }
  let j = parse_json(&restart.text);
  let mut csrf = value_string(j.get("csrf_token"));
  if csrf.is_empty() {
    return MuseLoginResult::fail("restart", "缺少 csrf_token");
  }
  let mut pe = j.get("password_encryption").cloned();
  if pe.as_ref().and_then(Value::as_object).is_none() {
    let start_headers = api_headers(&waterfall, Some(&csrf), true);
    let start = match post_json(
      &client,
      &mut jar,
      &format!("{MUSE}/api/auth/native/start"),
      &start_headers,
      &json!({}),
    )
    .await
    {
      Ok(r) => r,
      Err(e) => return MuseLoginResult::fail("start", e),
    };
    if start.status >= 400 {
      return MuseLoginResult::fail(
        "start",
        format!(
          "HTTP {}: {}",
          start.status,
          start.text.chars().take(200).collect::<String>()
        ),
      );
    }
    let j2 = parse_json(&start.text);
    pe = j2.get("password_encryption").cloned();
    // The browser keeps the restart CSRF token; a csrf_token in `start` is
    // not used for password confirmation.
  }
  let pe = match pe {
    Some(v) => v,
    None => {
      let keys = j
        .as_object()
        .map(|m| m.keys().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
      return MuseLoginResult::fail(
        "restart",
        format!("缺少 password_encryption（HTTP {}，keys={:?}）", restart.status, keys),
      );
    }
  };
  let key_id = pe.get("key_id").and_then(Value::as_i64).unwrap_or(-1);
  let public_key = value_string(pe.get("public_key"));
  if csrf.is_empty() {
    return MuseLoginResult::fail("restart", "缺少 csrf_token");
  }
  let sealed = match seal_password(password, key_id, &public_key) {
    Ok(v) => v,
    Err(e) => return MuseLoginResult::fail("password_seal", e),
  };
  let mut auth_headers = api_headers(&waterfall, Some(&csrf), true);

  let sent = match post_json(
    &client,
    &mut jar,
    &format!("{MUSE}/api/auth/native/send-otp"),
    &auth_headers,
    &json!({"contact_point": email, "region": "JP"}),
  )
  .await
  {
    Ok(r) => r,
    Err(e) => return MuseLoginResult::fail("send-otp", e),
  };
  if sent.status >= 400 {
    return MuseLoginResult::fail("send-otp", format!("HTTP {}: {}", sent.status, sent.text.chars().take(200).collect::<String>()));
  }
  let sent_json = parse_json(&sent.text);
  if json_bool_false(sent_json.get("password_login_available")) {
    return MuseLoginResult::fail("send-otp", "该账号未启用密码登录");
  }
  // send-otp rotates the Hatch CSRF token. confirm-password must use the
  // rotated token; reusing the restart token returns 403 csrfFailed.
  if let Some(token) = sent_json.get("csrf_token").and_then(Value::as_str) {
    if !token.is_empty() {
      csrf = token.to_string();
      auth_headers = api_headers(&waterfall, Some(&csrf), true);
    }
  }

  let mut data_resp = match post_json(
    &client,
    &mut jar,
    &format!("{MUSE}/api/auth/native/confirm-password"),
    &auth_headers,
    &json!({"password": sealed, "return_to": "/"}),
  )
  .await
  {
    Ok(r) => r,
    Err(e) => return MuseLoginResult::fail("confirm-password", e),
  };
  if data_resp.status >= 400 {
    return MuseLoginResult::fail("confirm-password", format!("HTTP {}: {}", data_resp.status, data_resp.text.chars().take(240).collect::<String>()));
  }
  let mut data = parse_json(&data_resp.text);
  let reg = value_string(data.get("registration_state"));
  if reg == "two_factor_required" || data.get("two_factor_data").is_some() {
    let methods = data
      .get("two_factor_methods")
      .or_else(|| data.pointer("/two_factor_data/two_factor_methods"))
      .and_then(Value::as_array)
      .cloned()
      .unwrap_or_default();
    let Some(method) = methods.iter().find(|m| {
      value_string(m.get("method_type")) == "TOTP"
        && !value_string(m.get("method_id")).is_empty()
    }) else {
      return MuseLoginResult::fail("two-factor", "未找到 TOTP 验证方式");
    };
    let method_id = value_string(method.get("method_id"));
    let digits = method
      .get("code_length")
      .and_then(|v| match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse::<u64>().ok(),
        _ => None,
      })
      .unwrap_or(6) as usize;
    sleep(Duration::from_millis(1500)).await;
    let code = match totp_code(totp_secret, now_secs(), digits) {
      Ok(c) => c,
      Err(e) => return MuseLoginResult::fail("totp", e),
    };
    let mut two = match post_json(
      &client,
      &mut jar,
      &format!("{MUSE}/api/auth/native/two-factor"),
      &auth_headers,
      &json!({"method_id": method_id, "code": code, "remember_device": true}),
    )
    .await
    {
      Ok(r) => r,
      Err(e) => return MuseLoginResult::fail("two-factor", e),
    };
    if two.status >= 400 || two.text.contains("invalidCode") {
      // Wait for the next 30-second TOTP window and retry once.
      let elapsed = now_secs() % 30;
      sleep(Duration::from_secs(30 - elapsed + 1)).await;
      let code2 = match totp_code(totp_secret, now_secs(), digits) {
        Ok(c) => c,
        Err(e) => return MuseLoginResult::fail("totp", e),
      };
      two = match post_json(
        &client,
        &mut jar,
        &format!("{MUSE}/api/auth/native/two-factor"),
        &auth_headers,
        &json!({"method_id": method_id, "code": code2, "remember_device": true}),
      )
      .await
      {
        Ok(r) => r,
        Err(e) => return MuseLoginResult::fail("two-factor", e),
      };
    }
    if two.status >= 400 {
      return MuseLoginResult::fail("two-factor", format!("HTTP {}: {}", two.status, two.text.chars().take(240).collect::<String>()));
    }
    data_resp = two;
    data = parse_json(&data_resp.text);
  }

  if value_string(data.get("registration_state")) == "account_selection_required" {
    let accounts = data.get("accounts").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut pick = String::new();
    for acct in &accounts {
      if let Some(profiles) = acct.get("profiles").and_then(Value::as_array) {
        for prof in profiles {
          if value_string(prof.get("display_name")).eq_ignore_ascii_case(email) {
            pick = value_string(acct.get("account_id"));
            break;
          }
        }
      }
      if !pick.is_empty() {
        break;
      }
    }
    if pick.is_empty() {
      pick = accounts.first().map(|a| value_string(a.get("account_id"))).unwrap_or_default();
    }
    if pick.is_empty() {
      return MuseLoginResult::fail("select-account", "账号选择失败");
    }
    let sel = match post_json(
      &client,
      &mut jar,
      &format!("{MUSE}/api/auth/native/select-account"),
      &auth_headers,
      &json!({"account_id": pick, "remember_device": true, "security_key_related_origins": true}),
    )
    .await
    {
      Ok(r) => r,
      Err(e) => return MuseLoginResult::fail("select-account", e),
    };
    if sel.status >= 400 {
      return MuseLoginResult::fail("select-account", format!("HTTP {}: {}", sel.status, sel.text.chars().take(240).collect::<String>()));
    }
    data_resp = sel;
    data = parse_json(&data_resp.text);
  }
  let _ = data_resp;
  let frl = data
    .pointer("/auth_meta_session/frl_access_token")
    .and_then(Value::as_str)
    .unwrap_or("")
    .to_string();
  if frl.is_empty() {
    if jar.get("hatch_sess").is_some() {
      return ensure_ufac(&client, &mut jar, yescaptcha_key, yescaptcha_base, selfie).await;
    }
    return MuseLoginResult::fail("auth", "未取得 frl_access_token");
  }

  let mut bootstrap_headers = nav_headers(&format!("{MUSE}/"), true);
  bootstrap_headers.push(("Origin".to_string(), MUSE.to_string()));
  let bootstrap = match follow(
    &client,
    &mut jar,
    Method::POST,
    &format!("{AUTH}/hatch/session/bootstrap/"),
    &bootstrap_headers,
    Some(format!("frl_access_token={}", url::form_urlencoded::byte_serialize(frl.as_bytes()).collect::<String>()).into_bytes()),
    Some("application/x-www-form-urlencoded"),
    12,
  )
  .await
  {
    Ok(r) => r,
    Err(e) => return MuseLoginResult::fail("bootstrap", e),
  };
  if jar.get("hatch_sess").is_none() {
    return MuseLoginResult::fail(
      "bootstrap",
      format!("bootstrap 后未取得 hatch_sess（HTTP {}）", bootstrap.status),
    );
  }
  let _ = bootstrap;
  ensure_ufac(&client, &mut jar, yescaptcha_key, yescaptcha_base, selfie).await
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn totp_matches_rfc_6238_sha1_vector() {
    let code = totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59, 8).unwrap();
    assert_eq!(code, "94287082");
  }

  #[tokio::test]
  #[ignore]
  async fn live_login_from_env() {
    let email = std::env::var("MUSE_TEST_EMAIL").expect("MUSE_TEST_EMAIL");
    let password = std::env::var("MUSE_TEST_PASSWORD").expect("MUSE_TEST_PASSWORD");
    let totp = std::env::var("MUSE_TEST_TOTP").expect("MUSE_TEST_TOTP");
    let key = std::env::var("MUSE_TEST_YESCAPTCHA_KEY").unwrap_or_default();
    let base = std::env::var("MUSE_TEST_YESCAPTCHA_BASE")
      .unwrap_or_else(|_| "https://api.yescaptcha.com".to_string());
    let selfie = std::env::var("MUSE_TEST_SELFIE")
      .ok()
      .and_then(|path| std::fs::read(path).ok());
    let result = login_muse_2fa(
      None,
      &email,
      &password,
      &totp,
      &key,
      &base,
      selfie.as_deref(),
    )
    .await;
    eprintln!(
      "live login: ok={} stage={} error={}",
      result.ok, result.stage, result.error
    );
    let post_2fa = matches!(
      result.stage.as_str(),
      "completed"
        | "frl_credit_card"
        | "access_verification"
        | "checkpoint"
        | "auth_check"
        | "bot_captcha_challenge_ui_state"
        | "image_upload_challenge_ui_state"
        | "awaiting_review_ui_state"
    );
    assert!(result.ok || post_2fa, "2FA login failed before UFAC: {}", result.error);
  }

  #[test]
  fn password_seal_has_expected_envelope_prefix() {
    let pk = B64.encode([7u8; 32]);
    let sealed = seal_password("demo-password", 3, &pk).unwrap();
    assert!(sealed.starts_with("#PWD_BROWSER:5:"));
  }
}
