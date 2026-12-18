/*
    name: RMM_GestorMSP_Agent
    family: GestorMSP
    author: Dylan Main
    date: 2026-12-18
    description: Product identification for the GestorMSP management agent and its components. This is NOT a malware signature — it matches every legitimate GestorMSP deployment by design, and a hit means nothing without deployment-authorization context. Derived from strings observed in a live scan, consolidated so that case variants of the product name count once rather than inflating a match total.
    reference: /families/gestormsp-rmm-abuse/
*/

rule RMM_GestorMSP_Agent
{
    meta:
        description = "Identifies GestorMSP management agent and supporting components"
        author      = "Dylan Main"
        date        = "2026-12-18"
        family      = "GestorMSP"
        category    = "RMM"
        severity    = "informational"
        note        = "Product identification only. Matches legitimate installations. Never alert on this alone — pair it with enrollment-authorization context."

    strings:
        // Product name. One nocase string covers every spacing and case
        // variant; enumerating them separately inflates a match count
        // without adding detection.
        $name = "GestorMSP" ascii wide nocase

        // Component executables. Fixed vendor filenames.
        $c1 = "gestormsp-agent" ascii wide nocase
        $c2 = "gestormsp-connect-host" ascii wide nocase
        $c3 = "gms-endpoint-mfa-service" ascii wide nocase
        $c4 = "gms-endpoint-mfa-shell" ascii wide nocase
        $c5 = "gms-activity-session" ascii wide nocase
        $c6 = "gms-session-host" ascii wide nocase
        $c7 = "gms-session-ui" ascii wide nocase
        $c8 = "gms-capture" ascii wide nocase

        // Fixed install and configuration paths.
        $p1 = "\\GestorMSP\\Agent\\" ascii wide nocase
        $p2 = "ProgramData\\GestorMSP" ascii wide nocase
        $p3 = "agent.yaml" ascii wide nocase

    condition:
        $name and (2 of ($c*) or (1 of ($c*) and 1 of ($p*)))
}
