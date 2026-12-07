//! Security event schema mirroring `proto/hxwaf/v1/event.proto` with OCSF Detection Finding mapping.

use serde::{Deserialize, Serialize};
use serde_json::json;

/// Security event emitted on block/shadow/anomaly findings, aligned with `hxwaf.v1.SecurityEvent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub request_id: String,
    pub timestamp_ms: u64,
    pub tenant: String,
    pub cell: String,
    pub client_ip: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub action: String,
    pub total_score: u32,
    pub matched_rules: Vec<String>,
    #[serde(default)]
    pub ja4: String,
    #[serde(default)]
    pub ja4h: String,
}

impl SecurityEvent {
    /// Maps this event to an OCSF v1.1 `Detection Finding` (`class_uid: 2004`, `category_uid: 2`)
    /// for SIEM / Kafka / ClickHouse ingestion.
    pub fn to_ocsf_json(&self) -> serde_json::Value {
        let severity_id = match self.action.as_str() {
            "block" if self.total_score >= 10 => 4, // High
            "block" => 3,                           // Medium
            s if s.starts_with("shadow") => 2,      // Low
            _ => 1,                                 // Informational
        };
        let disposition_id = if self.action == "block" { 2 } else { 1 }; // 2=Blocked, 1=Allowed

        json!({
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "category_uid": 2,
            "category_name": "Findings",
            "activity_id": 1,
            "type_uid": 200401,
            "time": self.timestamp_ms,
            "severity_id": severity_id,
            "disposition_id": disposition_id,
            "metadata": {
                "product": {
                    "name": "HXWAF",
                    "vendor_name": "HXWAF",
                },
                "tenant_uid": self.tenant,
                "correlation_uid": self.request_id,
            },
            "cloud": {
                "zone": self.cell,
            },
            "src_endpoint": {
                "ip": self.client_ip,
            },
            "http_request": {
                "http_method": self.method,
                "url": {
                    "hostname": self.host,
                    "path": self.path,
                },
            },
            "finding_info": {
                "uid": self.request_id,
                "title": format!("HXWAF {} ({})", self.action, self.matched_rules.join(",")),
                "analytic": {
                    "name": "hxwaf-pipeline",
                    "type_id": 1,
                },
            },
            "unmapped": {
                "action": self.action,
                "total_score": self.total_score,
                "matched_rules": self.matched_rules,
                "ja4": self.ja4,
                "ja4h": self.ja4h,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_event_serializes_and_maps_to_ocsf_detection_finding() {
        let ev = SecurityEvent {
            request_id: "req-ocsf-1".to_string(),
            timestamp_ms: 1_765_000_000_000,
            tenant: "default".to_string(),
            cell: "canary-1".to_string(),
            client_ip: "198.51.100.22".to_string(),
            host: "api.example.com".to_string(),
            method: "POST".to_string(),
            path: "/v1/login".to_string(),
            action: "block".to_string(),
            total_score: 10,
            matched_rules: vec!["semantic:sqli:raw:union-select".to_string()],
            ja4: String::new(),
            ja4h: String::new(),
        };

        let raw = serde_json::to_string(&ev).unwrap();
        let decoded: SecurityEvent = serde_json::from_str(&raw).unwrap();
        assert_eq!(decoded, ev);

        let ocsf = ev.to_ocsf_json();
        assert_eq!(ocsf["class_uid"], 2004);
        assert_eq!(ocsf["category_uid"], 2);
        assert_eq!(ocsf["severity_id"], 4);
        assert_eq!(ocsf["disposition_id"], 2);
        assert_eq!(ocsf["src_endpoint"]["ip"], "198.51.100.22");
        assert_eq!(ocsf["http_request"]["url"]["hostname"], "api.example.com");
        assert_eq!(ocsf["unmapped"]["total_score"], 10);
    }
}
