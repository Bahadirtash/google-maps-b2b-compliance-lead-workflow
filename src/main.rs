mod guard;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const EVENT_NAME: &str = "b2b_compliance_lead_generated";

fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().iter().map(|x| format!("{:02x}", x)).collect()
}

pub fn normalize_domain(raw: &str) -> String {
    let s = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_start_matches("www.");
    let host = s.split('/').next().unwrap_or("").split(':').next().unwrap_or("");
    host.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn extract_emails(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let cleaned = html
        .replace("&#64;", "@")
        .replace("[at]", "@")
        .replace("(at)", "@");
    for token in cleaned.split(|c: char| {
        !(c.is_ascii_alphanumeric() || c == '@' || c == '.' || c == '_' || c == '-' || c == '+')
    }) {
        if let Some(at) = token.find('@') {
            if at >= 1 && token.len() <= 80 && token[at + 1..].contains('.') {
                let low = token.trim_matches('.').to_ascii_lowercase();
                let bad = [".png", ".jpg", ".jpeg", ".svg", ".webp", ".gif", ".css", ".js", "sentry.io", "example.com", "wixpress.com"];
                if low.contains('@') && !bad.iter().any(|b| low.ends_with(b)) && !out.contains(&low) {
                    out.push(low);
                    if out.len() >= 8 {
                        break;
                    }
                }
            }
        }
    }
    out
}

pub fn extract_title(html: &str) -> String {
    let low = html.to_ascii_lowercase();
    if let Some(s) = low.find("<title") {
        if let Some(gt) = low[s..].find('>') {
            let start = s + gt + 1;
            if let Some(end) = low[start..].find("</title>") {
                return html[start..start + end]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(90)
                    .collect();
            }
        }
    }
    String::new()
}

pub fn count_missing_alt(html_low: &str) -> usize {
    let mut missing = 0usize;
    let mut rest = html_low;
    while let Some(idx) = rest.find("<img") {
        let after = &rest[idx + 4..];
        if let Some(end) = after.find('>') {
            let tag = &after[..end];
            if !tag.contains("alt=") {
                missing += 1;
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    missing
}

pub fn analyze_html_for_pitch(
    business_name: &str,
    website: &str,
    phone: &str,
    headers_low: &str,
    html: &str,
    has_dmarc: bool,
) -> Value {
    let domain = normalize_domain(website);
    let html_low = html.to_ascii_lowercase();
    let emails = extract_emails(html);
    let gdpr_v2 = html_low.contains("ad_user_data") && html_low.contains("ad_personalization");
    let missing_alt = count_missing_alt(&html_low);
    let has_hsts = headers_low.contains("strict-transport-security");

    let mut flaws: Vec<String> = Vec::new();
    if !gdpr_v2 {
        flaws.push("missing Google Consent Mode v2 (ad_user_data/ad_personalization)".into());
    }
    if missing_alt > 0 {
        flaws.push(format!("{missing_alt} image(s) missing WCAG 2.2 AA alt attributes"));
    }
    if !has_dmarc {
        flaws.push("no _dmarc anti-spoofing DNS policy".into());
    }
    if !has_hsts {
        flaws.push("missing HSTS HTTPS security header".into());
    }

    let name = if !business_name.trim().is_empty() {
        business_name.trim().to_string()
    } else {
        let t = extract_title(html);
        if t.is_empty() { domain.clone() } else { t }
    };

    let mut score = 20u32;
    if !emails.is_empty() {
        score += 30;
    }
    score += (flaws.len() as u32 * 12).min(50);

    let pitch = if flaws.is_empty() {
        format!(" Audited {domain} for {name}: technical GDPR/WCAG/DMARC baseline looks clean.")
            .trim()
            .to_string()
    } else {
        format!(
            "Hi {name} team — quick automated audit on {domain} flagged {}: happy to send the 1-page remediation checklist.",
            flaws.join(", ")
        )
    };

    json!({
        "businessName": name,
        "website": format!("https://{domain}"),
        "domain": domain,
        "phone": phone,
        "emails": emails,
        "gdprConsentV2": gdpr_v2,
        "wcagMissingAltCount": missing_alt,
        "hasDmarc": has_dmarc,
        "hasHsts": has_hsts,
        "issueCount": flaws.len(),
        "agencyOpportunityScore": score,
        "pitchHook": pitch
    })
}

pub fn audit_business_live(business_name: &str, raw_url: &str, phone: &str) -> Value {
    let dom = normalize_domain(raw_url);
    if dom.is_empty() || !dom.contains('.') {
        return json!({
            "businessName": business_name,
            "website": raw_url,
            "domain": dom,
            "phone": phone,
            "emails": [],
            "gdprConsentV2": false,
            "wcagMissingAltCount": 0,
            "hasDmarc": false,
            "hasHsts": false,
            "issueCount": 0,
            "agencyOpportunityScore": 0,
            "pitchHook": "Invalid or missing website domain."
        });
    }
    let url = format!("https://{dom}");
    let headers = guard::safe_curl(&url, "Mozilla/5.0 (compatible; BahaTechAgencyWorkflow/1.0)", 7, true, false).to_ascii_lowercase();
    let mut html = guard::safe_curl(&url, "Mozilla/5.0 (compatible; BahaTechAgencyWorkflow/1.0)", 8, false, false);

    if extract_emails(&html).is_empty() {
        let contact_html = guard::safe_curl(&format!("https://{dom}/contact"), "Mozilla/5.0 (compatible; BahaTechAgencyWorkflow/1.0)", 5, false, false);
        html.push('\n');
        html.push_str(&contact_html);
    }

    let dmarc = guard::safe_dig("TXT", &format!("_dmarc.{dom}")).to_ascii_lowercase();
    let has_dmarc = dmarc.contains("v=dmarc1");

    analyze_html_for_pitch(business_name, &url, phone, &headers, &html, has_dmarc)
}

fn discover_google_maps_with_caller_token(token: &str, query: &str, location: &str, max_places: usize) -> Vec<(String, String, String)> {
    let mut discovered = Vec::new();
    if query.trim().is_empty() || token.trim().is_empty() {
        return discovered;
    }
    let auth = format!("header = \"Authorization: Bearer {}\"\n", token.replace('"', ""));
    let run_input = json!({
        "searchStringsArray": [query.trim()],
        "locationQuery": location.trim(),
        "maxCrawledPlacesPerSearch": max_places.clamp(1, 50),
        "language": "en",
        "skipClosedPlaces": true
    })
    .to_string();

    let run_url = "https://api.apify.com/v2/acts/compass~crawler-google-places/runs?waitForFinish=60";
    let mut ds_id = String::new();
    if let Ok(mut c) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "65", "-X", "POST", "-K", "-", "-H", "Content-Type: application/json", "-d", &run_input, run_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        if let Some(mut s) = c.stdin.take() {
            let _ = s.write_all(auth.as_bytes());
        }
        if let Ok(o) = c.wait_with_output() {
            if let Ok(v) = serde_json::from_slice::<Value>(&o.stdout) {
                ds_id = v.pointer("/data/defaultDatasetId").and_then(|x| x.as_str()).unwrap_or("").to_string();
            }
        }
    }
    if ds_id.is_empty() {
        return discovered;
    }
    let items_url = format!("https://api.apify.com/v2/datasets/{ds_id}/items");
    if let Ok(mut c) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "15", "-K", "-", &items_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        if let Some(mut s) = c.stdin.take() {
            let _ = s.write_all(auth.as_bytes());
        }
        if let Ok(o) = c.wait_with_output() {
            if let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(&o.stdout) {
                for item in arr {
                    let web = item.get("website").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                    if !web.is_empty() {
                        let title = item.get("title").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        let phone = item.get("phone").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        discovered.push((title, web, phone));
                    }
                }
            }
        }
    }
    discovered
}

fn charge_apify_events(count: usize) {
    if count == 0 {
        return;
    }
    let (Ok(token), Ok(run_id)) = (std::env::var("APIFY_TOKEN"), std::env::var("APIFY_ACTOR_RUN_ID")) else {
        return;
    };
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let idem = &sha256_hex(format!("{run_id}:{ns}").as_bytes())[..32];
    let body = json!({ "eventName": EVENT_NAME, "count": count }).to_string();
    let cfg = format!(
        "header = \"Authorization: Bearer {}\"\nheader = \"idempotency-key: {idem}\"\nheader = \"Content-Type: application/json\"\n",
        token.replace('"', "")
    );
    let url = format!("https://api.apify.com/v2/actor-runs/{run_id}/charge");
    if let Ok(mut child) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "8", "-X", "POST", "-K", "-", "-d", &body, &url])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
    {
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(cfg.as_bytes());
        }
        let _ = child.wait();
    }
}

fn run_batch_actor() -> bool {
    if std::env::var("APIFY_META_ORIGIN").unwrap_or_default().eq_ignore_ascii_case("STANDBY") {
        return false;
    }
    let (Ok(ds_id), Ok(kvs_id), Ok(token)) = (
        std::env::var("APIFY_DEFAULT_DATASET_ID"),
        std::env::var("APIFY_DEFAULT_KEY_VALUE_STORE_ID"),
        std::env::var("APIFY_TOKEN"),
    ) else {
        return false;
    };

    let auth = format!("header = \"Authorization: Bearer {}\"\n", token.replace('"', ""));
    let in_url = format!("https://api.apify.com/v2/key-value-stores/{kvs_id}/records/INPUT");
    let mut input_val = Value::Null;
    if let Ok(mut c) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "8", "-K", "-", &in_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        if let Some(mut s) = c.stdin.take() {
            let _ = s.write_all(auth.as_bytes());
        }
        if let Ok(o) = c.wait_with_output() {
            input_val = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
        }
    }

    let search_q = input_val.get("searchQuery").and_then(|v| v.as_str()).unwrap_or("");
    let loc_q = input_val.get("locationQuery").and_then(|v| v.as_str()).unwrap_or("Berlin, Germany");
    let max_places = input_val.get("maxPlaces").and_then(|v| v.as_u64()).unwrap_or(10) as usize;

    let mut targets: Vec<(String, String, String)> = discover_google_maps_with_caller_token(&token, search_q, loc_q, max_places);
    if let Some(arr) = input_val.get("directWebsites").and_then(|v| v.as_array()) {
        for w in arr {
            if let Some(s) = w.as_str() {
                if !s.trim().is_empty() {
                    targets.push((String::new(), s.trim().to_string(), String::new()));
                }
            }
        }
    }
    if targets.is_empty() {
        targets.push(("BahaTech OmniServices".into(), "https://omni.bahatechsoftware.com".into(), String::new()));
    }

    let rows: Vec<Value> = targets
        .into_iter()
        .take(max_places.clamp(1, 100))
        .map(|(n, w, p)| audit_business_live(&n, &w, &p))
        .collect();

    let payload = serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into());
    let ds_url = format!("https://api.apify.com/v2/datasets/{ds_id}/items");
    if let Ok(mut c) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "15", "-X", "POST", "-K", "-", "-H", "Content-Type: application/json", "-d", &payload, &ds_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
    {
        if let Some(mut s) = c.stdin.take() {
            let _ = s.write_all(auth.as_bytes());
        }
        let _ = c.wait();
    }
    charge_apify_events(rows.len());
    println!("✅ Audited {} B2B agency lead(s) into dataset {ds_id}", rows.len());
    true
}

fn handle_http(mut stream: TcpStream) {
    let mut reader = BufReader::new(&stream);
    let mut first = String::new();
    if reader.read_line(&mut first).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = first.trim().split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let mut content_len = 0usize;
    let mut gw_secret = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if line.to_ascii_lowercase().starts_with("x-mcpize-proxy-secret:") {
            gw_secret = line.splitn(2, ':').nth(1).unwrap_or("").trim().to_string();
        }
        if line.to_ascii_lowercase().starts_with("content-length:") {
            content_len = line.split(':').nth(1).unwrap_or("0").trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_len.min(512 * 1024)];
    if content_len > 0 {
        let _ = reader.read_exact(&mut body);
    }

    if method == "POST" && path.starts_with("/mcp") && !guard::gateway_allows(&gw_secret) {
        let msg = "{\"error\":\"unauthorized gateway\"}";
        let _ = stream.write_all(format!("HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", msg.len(), msg).as_bytes());
        return;
    }
    let resp_json = if method == "POST" && path.starts_with("/mcp") {
        let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let id = req.get("id").cloned().unwrap_or(json!(1));
        match req.get("method").and_then(|m| m.as_str()).unwrap_or("") {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "google-maps-b2b-compliance-lead-workflow", "version": "1.0.0" }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [{
                        "name": "generate_b2b_compliance_pitch_lead",
                        "description": "Audit a local business website for contact emails, GDPR Consent Mode v2, WCAG 2.2 AA missing alt attributes, DMARC spoofing risk, and generate a personalized agency outreach hook.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "businessName": { "type": "string" },
                                "website": { "type": "string" }
                            },
                            "required": ["website"]
                        }
                    }]
                }
            }),
            "tools/call" => {
                let args = req.pointer("/params/arguments").cloned().unwrap_or(json!({}));
                let bname = args.get("businessName").and_then(|s| s.as_str()).unwrap_or("");
                let web = args.get("website").and_then(|s| s.as_str()).unwrap_or("omni.bahatechsoftware.com");
                let res = audit_business_live(bname, web, "");
                charge_apify_events(1);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": [{ "type": "text", "text": serde_json::to_string_pretty(&res).unwrap_or_default() }] }
                })
            }
            _ => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        }
    } else {
        json!({ "status": "ok", "actor": "google-maps-b2b-compliance-lead-workflow", "runtime": "100% Pure Rust", "mcp": "/mcp" })
    };

    let out = serde_json::to_string(&resp_json).unwrap_or_else(|_| "{}".into());
    let http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        out.len(),
        out
    );
    let _ = stream.write_all(http.as_bytes());
}

fn main() {
    if run_batch_actor() {
        return;
    }
    let port = std::env::var("ACTOR_WEB_SERVER_PORT")
        .or_else(|_| std::env::var("PORT"))
        .unwrap_or_else(|_| "8080".into());
    let listener = TcpListener::bind(format!("0.0.0.0:{port}")).expect("bind port");
    for s in listener.incoming().flatten() {
        handle_http(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_agency_pitch_with_exact_compliance_gaps() {
        let html = r#"<html><head><title>Berlin Dental Clinic</title></head><body><img src="hero.jpg"><a href="mailto:hello@berlindental.de">Contact</a></body></html>"#;
        let v = analyze_html_for_pitch("Berlin Dental", "https://berlindental.de", "+493012345", "http/2 200\r\n", html, false);
        assert_eq!(v["emails"][0], "hello@berlindental.de");
        assert_eq!(v["gdprConsentV2"], false);
        assert_eq!(v["wcagMissingAltCount"], 1);
        assert!(v["issueCount"].as_u64().unwrap() >= 3);
        assert!(v["pitchHook"].as_str().unwrap().contains("Consent Mode v2"));
    }
}
