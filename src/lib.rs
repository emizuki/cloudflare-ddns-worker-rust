use base64::Engine;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use subtle::ConstantTimeEq;
use worker::*;

// --- Cloudflare API Types ---

#[derive(Deserialize)]
struct CfListResponse<T> {
    result: Option<Vec<T>>,
}

#[derive(Deserialize)]
struct ZoneResult {
    id: String,
}

#[derive(Deserialize)]
struct DnsRecord {
    id: String,
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    #[allow(dead_code)]
    content: String,
}

#[derive(Serialize)]
struct DnsRecordPayload {
    #[serde(rename = "type")]
    record_type: String,
    name: String,
    content: String,
    proxied: bool,
    ttl: u32,
}

// --- Outbound HTTP Helpers ---

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

async fn cf_api_get<T: for<'de> Deserialize<'de>>(path: &str, token: &str) -> Result<Option<T>> {
    let url = format!("{CF_API_BASE}/{path}");
    let headers = Headers::new();
    headers.set("Authorization", &format!("Bearer {token}"))?;

    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(headers);

    let req = Request::new_with_init(&url, &init)?;
    let mut resp = Fetch::Request(req).send().await?;

    if !(200..300).contains(&resp.status_code()) {
        return Ok(None);
    }

    let text = resp.text().await?;
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|e| Error::RustError(e.to_string()))
}

async fn cf_api_post<T: for<'de> Deserialize<'de>, B: Serialize>(
    path: &str,
    body: &B,
    token: &str,
) -> Result<Option<T>> {
    let url = format!("{CF_API_BASE}/{path}");
    let headers = Headers::new();
    headers.set("Authorization", &format!("Bearer {token}"))?;
    headers.set("Content-Type", "application/json")?;

    let body_str = serde_json::to_string(body).map_err(|e| Error::RustError(e.to_string()))?;

    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(wasm_bindgen::JsValue::from_str(&body_str)));

    let req = Request::new_with_init(&url, &init)?;
    let mut resp = Fetch::Request(req).send().await?;

    if !(200..300).contains(&resp.status_code()) {
        return Ok(None);
    }

    let text = resp.text().await?;
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|e| Error::RustError(e.to_string()))
}

async fn cf_api_put<T: for<'de> Deserialize<'de>, B: Serialize>(
    path: &str,
    body: &B,
    token: &str,
) -> Result<Option<T>> {
    let url = format!("{CF_API_BASE}/{path}");
    let headers = Headers::new();
    headers.set("Authorization", &format!("Bearer {token}"))?;
    headers.set("Content-Type", "application/json")?;

    let body_str = serde_json::to_string(body).map_err(|e| Error::RustError(e.to_string()))?;

    let mut init = RequestInit::new();
    init.with_method(Method::Put)
        .with_headers(headers)
        .with_body(Some(wasm_bindgen::JsValue::from_str(&body_str)));

    let req = Request::new_with_init(&url, &init)?;
    let mut resp = Fetch::Request(req).send().await?;

    if !(200..300).contains(&resp.status_code()) {
        return Ok(None);
    }

    let text = resp.text().await?;
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|e| Error::RustError(e.to_string()))
}

// --- Zone Lookup (cloudflare-ddns pattern) ---

async fn find_zone_id(hostname: &str, token: &str) -> Result<Option<String>> {
    let mut current = hostname.to_string();
    loop {
        let resp: Option<CfListResponse<ZoneResult>> =
            cf_api_get(&format!("zones?name={current}"), token).await?;
        if let Some(r) = resp {
            if let Some(zones) = r.result {
                if let Some(zone) = zones.first() {
                    return Ok(Some(zone.id.clone()));
                }
            }
        }
        // Try parent domain
        if let Some(pos) = current.find('.') {
            current = current[pos + 1..].to_string();
            if !current.contains('.') {
                break;
            }
        } else {
            break;
        }
    }
    Ok(None)
}

// --- Auth Helpers ---

fn timing_safe_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn unauthorized_response() -> Result<Response> {
    let headers = Headers::new();
    headers.set(
        "WWW-Authenticate",
        r#"Basic realm="Cloudflare DDNS Worker", charset="UTF-8""#,
    )?;
    Ok(Response::error("You need to login.", 401)?.with_headers(headers))
}

// --- Main Handler ---

async fn handle_request(req: HttpRequest, env: Env) -> Result<Response> {
    let basic_user = env.secret("BASIC_USER")?.to_string();
    let basic_pass = env.secret("BASIC_PASS")?.to_string();
    let cf_api_token = env.secret("CF_API_TOKEN")?.to_string();

    // Extract Authorization header
    let authorization = match req.headers().get("Authorization") {
        Some(auth) => auth
            .to_str()
            .map_err(|_| Error::RustError("Invalid header value".into()))?
            .to_string(),
        None => return unauthorized_response(),
    };

    // Validate Basic scheme
    let Some(encoded) = authorization.strip_prefix("Basic ") else {
        return Response::error("Malformed authorization header.", 400);
    };

    // Decode credentials
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim().as_bytes())
        .map_err(|_| Error::RustError("Invalid base64".into()))?;
    let credentials = String::from_utf8(decoded)
        .map_err(|_| Error::RustError("Invalid UTF-8 in credentials".into()))?;

    // Split on first colon
    let Some(colon_idx) = credentials.find(':') else {
        return Response::error("Malformed authorization header.", 400);
    };
    let user = &credentials[..colon_idx];
    let pass = &credentials[colon_idx + 1..];

    // Timing-safe credential comparison
    if !timing_safe_eq(&basic_user, user) || !timing_safe_eq(&basic_pass, pass) {
        return unauthorized_response();
    }

    // Extract query parameters
    let uri = req.uri();
    let query = uri.query().unwrap_or("");
    let params: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let hostname = match params.iter().find(|(k, _)| k == "hostname") {
        Some((_, v)) => v.clone(),
        None => return Response::error("No hostname provided", 400),
    };

    let myip = match params.iter().find(|(k, _)| k == "myip") {
        Some((_, v)) => v.clone(),
        None => return Response::error("No myip provided", 400),
    };

    // Validate IP address
    let ip: IpAddr = match myip.parse() {
        Ok(ip) => ip,
        Err(_) => return Response::error("Invalid IP address", 400),
    };

    let record_type = match ip {
        IpAddr::V4(_) => "A",
        IpAddr::V6(_) => "AAAA",
    };

    // Find zone
    let zone_id = match find_zone_id(&hostname, &cf_api_token).await? {
        Some(id) => id,
        None => return Response::error("Zone not found", 400),
    };

    // List existing DNS records
    let records_path = format!("zones/{zone_id}/dns_records?per_page=100&type={record_type}");
    let records: Vec<DnsRecord> =
        cf_api_get::<CfListResponse<DnsRecord>>(&records_path, &cf_api_token)
            .await?
            .and_then(|r| r.result)
            .unwrap_or_default();

    // Find existing record matching hostname and type
    let existing = records
        .iter()
        .find(|r| r.name == hostname && r.record_type == record_type);

    let payload = DnsRecordPayload {
        record_type: record_type.to_string(),
        name: hostname.clone(),
        content: ip.to_string(),
        proxied: false,
        ttl: 300,
    };

    if let Some(record) = existing {
        // Update existing record
        let path = format!("zones/{zone_id}/dns_records/{}", record.id);
        cf_api_put::<serde_json::Value, _>(&path, &payload, &cf_api_token)
            .await?
            .ok_or_else(|| Error::RustError("Failed to update DNS record".into()))?;
        Response::ok("DNS record updated successfully")
    } else {
        // Create new record
        let path = format!("zones/{zone_id}/dns_records");
        cf_api_post::<serde_json::Value, _>(&path, &payload, &cf_api_token)
            .await?
            .ok_or_else(|| Error::RustError("Failed to create DNS record".into()))?;
        Response::ok("DNS record created successfully")
    }
}

#[event(fetch)]
async fn fetch(req: HttpRequest, env: Env, _ctx: Context) -> Result<HttpResponse> {
    let resp = match handle_request(req, env).await {
        Ok(resp) => resp,
        Err(e) => {
            console_error!("Error: {e}");
            Response::error("Error modifying DNS record", 500)?
        }
    };
    resp.try_into()
}
