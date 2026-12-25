//! Backend module map for later slices. Each module is a documented stub in
//! Slice 1 so the approved design has a home in code without pretending the
//! function exists yet.

/// Slice 2: Ethernet discovery (ping sweep, ARP, vendor OUI, web detection,
/// SNMP/LLDP), Safe Apply + Auto-Restore platform layer per OS.
pub mod discovery {
    pub const SLICE: u8 = 2;
}

/// Slice 2–3: BACnet/IP, Modbus TCP, Modbus RTU, BACnet MS/TP, raw hex.
pub mod protocols {
    pub const SLICE: u8 = 2;
}

/// Slice 3: serial ports, listen-only capture, active-read polling.
pub mod serial {
    pub const SLICE: u8 = 3;
}

/// Slice 4: communication health index, subscores, deduction waterfall.
pub mod health {
    pub const SLICE: u8 = 4;

    /// Weighted deduction model mirrored by the Slice 1 simulator UI.
    pub fn score_from_deductions(deductions: &[u32]) -> u32 {
        100u32.saturating_sub(deductions.iter().sum())
    }

    #[cfg(test)]
    mod tests {
        use super::score_from_deductions;

        #[test]
        fn approved_sample_scores_72() {
            // Slave 9 silent 14 + CRC 8 + VFD exception 4 + unknown 2.
            assert_eq!(score_from_deductions(&[14, 8, 4, 2]), 72);
        }

        #[test]
        fn no_faults_scores_100() {
            assert_eq!(score_from_deductions(&[]), 100);
        }
    }
}

/// Slice 4: troubleshooter advisor rules from scan/capture evidence.
pub mod advisor {
    pub const SLICE: u8 = 4;
}

/// Slice 5: .basnet session store (SQLite + attachments), autosave,
/// offline reopen, compare/trend. Timestamps stored UTC + capture offset.
pub mod session {
    pub const SLICE: u8 = 5;
}

/// Slice 5: PDF evidence, auto filename, signature, bundle
/// (.pdf/.basnet/.pcapng/.csv), SHA-256 + QR verification.
pub mod export {
    pub const SLICE: u8 = 5;
}

/// Optional passive Ethernet capture: detect Npcap (Windows) / libpcap
/// (macOS/Linux) and guide install. Never bundle free Npcap without the
/// required OEM/redistribution license.
pub mod capture_driver {
    pub const OPTIONAL: bool = true;
}
