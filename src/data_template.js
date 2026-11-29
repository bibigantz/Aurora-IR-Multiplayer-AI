// Main Data Template for new & migrated Aurora IR Case Files (v8 Non-Locking Multiplayer Schema)

storage_format_version = 8

data_template = {
    "storage_format_version": storage_format_version,
    "locked": false,
    "multiplayer_enabled": true,
    "wal_mode": "WAL",
    "case_id": "INC-2026-001",
    "client": "",
    "start_date": "",
    "summary": "",
    "analysts": [],
    "merge_history": [],
    "timeline": [],
    "investigated_systems": [],
    "malware": [],
    "compromised_accounts": [],
    "network_indicators": [],
    "exfiltration": [],
    "hosts": [],
    "systems": [],
    "osint": [],
    "investigators": [],
    "evidence": [],
    "actions": [],
    "casenotes": [],
    "event_types": [
        { id: 1, text: "EventLog" },
        { id: 2, text: "EDR / Sysmon" },
        { id: 3, text: "Malware" },
        { id: 4, text: "Lateral Movement" },
        { id: 5, text: "C2" },
        { id: 6, text: "Exfil" },
        { id: 7, text: "Credential Access" },
        { id: 8, text: "Persistence" },
        { id: 9, text: "File" },
        { id: 10, text: "eMail" },
        { id: 11, text: "Human" },
        { id: 12, text: "Engagement" },
        { id: 13, text: "Misc" }
    ],
    "system_types": [
        { id: 1, text: "Workstation" },
        { id: 2, text: "Server" },
        { id: 3, text: "Domain Controller" },
        { id: 4, text: "Cloud / VM" },
        { id: 5, text: "Networking / Firewall" },
        { id: 6, text: "Identity / SaaS" },
        { id: 7, text: "Attacker Infra" },
        { id: 8, text: "Other" }
    ],
    "verdicts": [
        { id: 1, text: "Infected" },
        { id: 2, text: "Accessed" },
        { id: 3, text: "Commodity" },
        { id: 4, text: "Clean" }
    ],
    "status": [
        { id: 1, text: "Assigned" },
        { id: 2, text: "In Progress" },
        { id: 3, text: "Completed" },
        { id: 4, text: "Closed" },
        { id: 5, text: "Rejected" }
    ],
    "task_types": [
        { id: 1, text: "Information request" },
        { id: 2, text: "Analysis" },
        { id: 3, text: "Deliverable" },
        { id: 4, text: "Checkpoint" },
        { id: 5, text: "Other" }
    ],
    "direction": [
        { id: 1, text: "<-" },
        { id: 2, text: "->" }
    ],
    "killchain": [
        { id: 1, text: "Recon" },
        { id: 2, text: "Weaponization" },
        { id: 3, text: "Delivery" },
        { id: 4, text: "Exploitation" },
        { id: 5, text: "Installation" },
        { id: 6, text: "C2" },
        { id: 7, text: "Actions on Obj." }
    ],
    "evidence_types": [
        { id: 1, text: "File" },
        { id: 2, text: "System Logs" },
        { id: 3, text: "Network Logs" },
        { id: 4, text: "Triaged System" },
        { id: 5, text: "Cloned System" },
        { id: 6, text: "Memory Dump" },
        { id: 7, text: "External Source" },
        { id: 8, text: "Other" }
    ]
}

misp_attribute_types = [
    { id: 1, text: 'filename' },
    { id: 2, text: 'domain' },
    { id: 3, text: 'ip-dst' },
    { id: 4, text: 'ip-dst|port' },
    { id: 5, text: 'ip-src' },
    { id: 6, text: 'ip-src|port' },
    { id: 7, text: 'md5' },
    { id: 8, text: 'url' },
    { id: 9, text: 'domain|ip' }
];
