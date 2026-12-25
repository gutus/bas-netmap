//! Evidence-based possible-topology detection. A layout is never chosen
//! manually and physical cabling is never claimed without neighbour
//! (SNMP/LLDP/RSTP) evidence.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TopologyEvidence {
    pub gateway_ip: Option<String>,
    pub device_ips: Vec<String>,
    #[serde(default)]
    pub switch_ips: Vec<String>,
    /// Confirmed neighbour links (LLDP/SNMP/RSTP), pairs of node ids/IPs.
    #[serde(default)]
    pub neighbor_links: Vec<(String, String)>,
    #[serde(default)]
    pub serial_protocol: String,
    #[serde(default)]
    pub serial_device_count: usize,
    #[serde(default)]
    pub token_seen: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TopologyDetection {
    pub kind: String, // star | ring | bus | tree | undetermined
    pub confidence: String, // High | Medium | Low
    pub why: String,
    pub supported: Vec<String>,
    pub center: Option<String>,
}

fn has_cycle(links: &[(String, String)]) -> bool {
    // Union-find: an edge joining already-connected nodes closes a cycle.
    let mut parent: HashMap<String, String> = HashMap::new();
    fn find(p: &mut HashMap<String, String>, x: &str) -> String {
        let mut root = x.to_string();
        while p.get(&root).map(|v| v != &root).unwrap_or(false) {
            root = p[&root].clone();
        }
        p.entry(x.to_string()).or_insert_with(|| x.to_string());
        root
    }
    for (a, b) in links {
        if a == b {
            return true;
        }
        let ra = find(&mut parent, a);
        let rb = find(&mut parent, b);
        if ra == rb {
            return true;
        }
        parent.insert(ra, rb);
    }
    false
}

pub fn detect(ev: &TopologyEvidence) -> TopologyDetection {
    let mut supported: Vec<String> = Vec::new();
    let serial = ev.serial_device_count > 0;
    if serial {
        supported.push("bus".into());
        if ev.token_seen || ev.serial_protocol.to_lowercase().contains("ms/tp") {
            supported.push("ring".into());
        }
    }
    if !ev.neighbor_links.is_empty() {
        if has_cycle(&ev.neighbor_links) {
            supported.push("ring".into());
            return TopologyDetection {
                kind: "ring".into(),
                confidence: "High".into(),
                why: "Confirmed neighbour links form a closed cycle.".into(),
                supported,
                center: None,
            };
        }
        let switches: HashSet<&String> = ev.switch_ips.iter().collect();
        let switch_links = ev
            .neighbor_links
            .iter()
            .filter(|(a, b)| switches.contains(a) && switches.contains(b))
            .count();
        if ev.switch_ips.len() >= 2 && switch_links >= 1 {
            supported.push("tree".into());
            return TopologyDetection {
                kind: "tree".into(),
                confidence: "High".into(),
                why: "Multiple switches with confirmed uplink links form a hierarchy.".into(),
                supported,
                center: ev.switch_ips.first().cloned(),
            };
        }
        supported.push("star".into());
        return TopologyDetection {
            kind: "star".into(),
            confidence: "High".into(),
            why: "Confirmed neighbour links radiate from one switch/gateway point.".into(),
            supported,
            center: ev.switch_ips.first().cloned().or_else(|| ev.gateway_ip.clone()),
        };
    }
    if serial && ev.device_ips.is_empty() {
        let token = ev.token_seen || ev.serial_protocol.to_lowercase().contains("ms/tp");
        return TopologyDetection {
            kind: "bus".into(),
            confidence: "High".into(),
            why: if token {
                "Serial trunk with MS/TP token rotation: physical bus, logical token ring.".into()
            } else {
                "Serial devices share one RS-485 trunk.".into()
            },
            supported,
            center: None,
        };
    }
    if let Some(gw) = &ev.gateway_ip {
        if ev.device_ips.iter().any(|ip| ip == gw) && ev.device_ips.len() >= 2 {
            supported.push("star".into());
            return TopologyDetection {
                kind: "star".into(),
                confidence: "Medium".into(),
                why: "One gateway/switch point; devices answer directly on the same subnet; no neighbour chain or cycle evidence. Physical cabling not confirmed.".into(),
                supported,
                center: Some(gw.clone()),
            };
        }
    }
    if !ev.device_ips.is_empty() {
        return TopologyDetection {
            kind: "undetermined".into(),
            confidence: "Low".into(),
            why: "Devices found, but no gateway, switch, or neighbour evidence to infer a form. Managed-switch SNMP/LLDP would confirm links.".into(),
            supported,
            center: None,
        };
    }
    TopologyDetection {
        kind: "undetermined".into(),
        confidence: "Low".into(),
        why: "No scan evidence yet.".into(),
        supported,
        center: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn star_from_gateway() {
        let ev = TopologyEvidence {
            gateway_ip: Some("192.168.1.1".into()),
            device_ips: vec!["192.168.1.1".into(), "192.168.1.20".into()],
            ..Default::default()
        };
        let d = detect(&ev);
        assert_eq!(d.kind, "star");
        assert_eq!(d.center.as_deref(), Some("192.168.1.1"));
        assert!(!d.supported.contains(&"ring".to_string()));
    }

    #[test]
    fn ring_from_neighbor_cycle() {
        let ev = TopologyEvidence {
            neighbor_links: vec![
                ("sw1".into(), "sw2".into()),
                ("sw2".into(), "sw3".into()),
                ("sw3".into(), "sw1".into()),
            ],
            ..Default::default()
        };
        assert_eq!(detect(&ev).kind, "ring");
    }

    #[test]
    fn bus_from_serial_and_token_ring_supported() {
        let ev = TopologyEvidence {
            serial_protocol: "BACnet MS/TP".into(),
            serial_device_count: 4,
            token_seen: true,
            ..Default::default()
        };
        let d = detect(&ev);
        assert_eq!(d.kind, "bus");
        assert!(d.supported.contains(&"ring".to_string()));
    }

    #[test]
    fn tree_from_switch_hierarchy() {
        let ev = TopologyEvidence {
            switch_ips: vec!["10.0.0.2".into(), "10.0.0.3".into()],
            neighbor_links: vec![("10.0.0.2".into(), "10.0.0.3".into())],
            ..Default::default()
        };
        assert_eq!(detect(&ev).kind, "tree");
    }

    #[test]
    fn undetermined_without_evidence() {
        assert_eq!(detect(&TopologyEvidence::default()).kind, "undetermined");
        let ev = TopologyEvidence { device_ips: vec!["10.0.0.9".into()], ..Default::default() };
        assert_eq!(detect(&ev).kind, "undetermined");
    }
}
