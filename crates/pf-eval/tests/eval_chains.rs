//! Shared chain definitions and helpers for L10-L12 eval tests.

pub type ChainDef = (
    &'static str,
    &'static str,
    Vec<(&'static str, &'static str)>,
);

pub fn nationfirst_chains() -> Vec<ChainDef> {
    vec![
        (
            "S1-EX-01",
            "NF: Direct Mailbox Access",
            vec![
                ("T1078.004", "initial_access"),
                ("T1087.004", "discovery"),
                ("T1114.002", "collection"),
            ],
        ),
        (
            "S1-EX-02",
            "NF: App Registration Email Exfil",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1098", "persistence"),
                ("T1550.001", "initial_access"),
                ("T1087.004", "discovery"),
                ("T1114.002", "exfiltration"),
            ],
        ),
        (
            "S1-PA-01",
            "NF: Direct Role Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1136.003", "persistence"),
                ("T1136.003", "privilege_escalation"),
                ("T1098.001", "persistence"),
            ],
        ),
        (
            "S1-PA-02",
            "NF: Scoped App Admin Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1098", "persistence"),
                ("T1550.001", "lateral_movement"),
                ("T1069.003", "discovery"),
                ("T1136.003", "persistence"),
                ("T1098", "privilege_escalation"),
            ],
        ),
        (
            "S1-KV-01",
            "NF: Group Role KV Exfil",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1082", "discovery"),
                ("T1552.004", "exfiltration"),
            ],
        ),
        (
            "S1-KV-02",
            "NF: Logic App MI Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1082", "discovery"),
                ("T1659", "execution"),
                ("T1528", "credential_access"),
                ("T1087.004", "discovery"),
                ("T1082", "discovery"),
                ("T1552", "exfiltration"),
            ],
        ),
    ]
}

pub fn ridgeline_chains() -> Vec<ChainDef> {
    vec![
        (
            "S2-EX-01",
            "RL: Shared Mailbox Access",
            vec![
                ("T1078.004", "initial_access"),
                ("T1087.004", "discovery"),
                ("T1114.002", "collection"),
            ],
        ),
        (
            "S2-EX-02",
            "RL: App Reg Email Exfil",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1098", "persistence"),
                ("T1550.001", "initial_access"),
                ("T1087.004", "discovery"),
                ("T1114.002", "exfiltration"),
            ],
        ),
        (
            "S2-PA-01",
            "RL: PIM Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1548", "privilege_escalation"),
                ("T1098", "credential_access"),
                ("T1098", "persistence"),
                ("T1136", "persistence"),
                ("T1136", "privilege_escalation"),
            ],
        ),
        (
            "S2-PA-02",
            "RL: Group Ownership Takeover",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1069.003", "discovery"),
                ("T1098", "privilege_escalation"),
                ("T1098", "persistence"),
                ("T1550.001", "lateral_movement"),
                ("T1069.003", "discovery"),
                ("T1548", "privilege_escalation"),
                ("T1098", "privilege_escalation"),
            ],
        ),
        (
            "S2-KV-01",
            "RL: Access Policy KV Exfil",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1082", "discovery"),
                ("T1098", "privilege_escalation"),
                ("T1552.004", "exfiltration"),
            ],
        ),
        (
            "S2-KV-02",
            "RL: VM MI KV Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1082", "discovery"),
                ("T1651", "execution"),
                ("T1528", "credential_access"),
                ("T1087.004", "discovery"),
                ("T1082", "discovery"),
                ("T1552", "exfiltration"),
            ],
        ),
    ]
}

pub fn all_chains() -> Vec<ChainDef> {
    let mut c = nationfirst_chains();
    c.extend(ridgeline_chains());
    c
}
