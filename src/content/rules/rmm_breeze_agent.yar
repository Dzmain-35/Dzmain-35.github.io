/*
    name: RMM_Breeze_Agent
    family: Breeze RMM
    author: Dylan Main
    date: 2026-12-15
    description: Product identification for the Breeze RMM agent and its components. This is NOT a malware signature — it matches legitimate Breeze deployments by design, and a hit requires deployment-authorization context to mean anything.
    reference: /families/breeze-rmm-abuse/
*/

rule RMM_Breeze_Agent
{
    meta:
        description = "Identifies Breeze RMM agent and supporting components"
        author      = "Dylan Main"
        date        = "2026-12-15"
        family      = "Breeze RMM"
        category    = "RMM"
        severity    = "informational"
        note        = "Product identification only. Matches legitimate installations. Never alert on this alone — pair it with enrollment-authorization context."

    strings:
        // Product strings — distinctive enough to stand alone for identification
        $a1 = "Breeze RMM User Helper" ascii wide nocase
        $a2 = "Breeze RMM Watchdog" ascii wide nocase
        $a3 = "Copyright (c) Breeze RMM" ascii wide nocase

        // Component names
        $b1 = "breeze-agent.exe" ascii wide nocase
        $b2 = "breeze-user-helper.exe" ascii wide nocase
        $b3 = "breeze-watchdog.exe" ascii wide nocase
        $b4 = "breeze-agent-ipc" ascii wide nocase
        $b5 = "Breeze-LUA-Discovery" ascii wide nocase

        // Configuration environment variables
        $c1 = "BREEZE_SERVER_URL" ascii wide
        $c2 = "BREEZE_PAM_ENABLED" ascii wide
        $c3 = "BREEZE_OWNERSHIP_EPOCH" ascii wide
        $c4 = "BREEZE_TUNNEL_DIAG" ascii wide

        // Install paths and the PAM elevation account
        $d1 = "\\ProgramData\\Breeze\\" ascii wide nocase
        $d2 = "\\Program Files\\Breeze\\" ascii wide nocase
        $d3 = "~breeze_elev" ascii wide nocase

    condition:
        any of ($a*) or
        3 of ($b*) or
        (2 of ($c*) and 1 of ($d*)) or
        (2 of ($b*) and 1 of ($d*))
}
