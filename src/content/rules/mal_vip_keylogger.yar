/*
    name: Mal_VIP_Keylogger
    family: VIP Keylogger
    author: Dylan Main
    date: 2026-10-19
    description: Identifies VIP Keylogger by its recovery banner and credential-recovery output template. Matched strings appear as UTF-16 in process memory.
    reference: /families/vip-keylogger/
*/

rule Mal_VIP_Keylogger
{
    meta:
        author      = "Dylan Main"
        description = "Identifies VIP Keylogger by its credential-recovery output template"
        confidence  = "high"
        note        = "Strings were recovered as UTF-16 from process memory; ascii wide is required or the rule misses them."

    strings:
        // Recovery banner — the strongest single identifier
        $banner   = "VIP Recovery"      ascii wide nocase

        // Credential-recovery output template, repeated throughout memory
        $template = "Recovered From:"   ascii wide
        $fields   = "OutlookURL:"       ascii wide
        $imap     = "IMAP Password"     ascii wide

    condition:
        $banner or 2 of ($template, $fields, $imap)
}
