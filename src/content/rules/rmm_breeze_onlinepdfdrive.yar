/*
    name: RMM_Breeze_OnlinePDFDrive
    family: Breeze RMM Abuse
    author: Dylan Main
    date: 2026-12-15
    description: Detects the observed Breeze RMM campaign infrastructure. Requires the campaign domain plus a Breeze component string, so it does not fire on legitimate Breeze deployments. Intended for process memory, configuration files and extracted artifacts — the enrollment domain may be absent from the original MSI.
    reference: /families/breeze-rmm-abuse/
*/

rule RMM_Breeze_OnlinePDFDrive
{
    meta:
        description = "Detects observed Breeze RMM campaign infrastructure"
        author      = "Dylan Main"
        date        = "2026-12-15"
        family      = "Breeze RMM Abuse"
        severity    = "high"
        note        = "For process memory, agent.yaml and extracted artifacts. The campaign domain is unlikely to appear inside the unmodified MSI, since enrollment travels in the filename."

    strings:
        $domain = "breeze.onlinepdfdrive.online" ascii wide nocase
        $agent  = "breeze-agent" ascii wide nocase
        $pipe   = "breeze-agent-ipc" ascii wide nocase
        $ws     = "/api/v1/agent-ws/" ascii wide nocase
        $config = "server_url:" ascii wide nocase

    condition:
        $domain and 1 of ($agent, $pipe, $ws, $config)
}
