/*
    name: Mal_Xgandon_Memory
    family: Xgandon
    author: Dylan Main
    date: 2026-12-23
    description: Header-independent companion to Mal_Xgandon_Native, for process memory and strings exports where no PE header is present and strings may be UTF-16. Requires the configuration marker or a populated registration record, plus corroboration. Covers the one place the runtime evidence in this case actually lived, which the PE-anchored triage rules cannot reach.
    reference: /families/xgandon/
*/

rule Mal_Xgandon_Memory : rat memory
{
    meta:
        description = "Xgandon runtime artifacts in process memory or a strings export"
        author      = "Dylan Main"
        date        = "2026-12-23"
        family      = "Xgandon"
        campaign    = "ITZ"
        severity    = "high"
        note        = "No PE header required, ascii and wide throughout. A match shows the configuration or registration record is resident; it does not show that a C2 session succeeded."
        reference   = "https://dmain.co/families/xgandon/"

    strings:
        // Anchors — one required.
        $cfg   = "BOTCFG|host=" ascii wide
        $clip  = "CLIPPER_CONFIG" ascii wide
        $build = "Xgandon\\BotC2" ascii wide nocase

        // Corroboration — two required.
        $s1 = "PASSKEY_ENUM_RESPONSE" ascii wide
        $s2 = "CLIPPER_LOG" ascii wide
        $s3 = "SCREENCAST_STATUS" ascii wide
        $s4 = "WIN_NOTIFY" ascii wide
        $s5 = "TERMINAL_OUTPUT" ascii wide
        $s6 = "CRYPTO_FOUND" ascii wide
        $s7 = "FM_CHUNK" ascii wide
        $s8 = "ELEVATE_STATUS" ascii wide

        // Configured infrastructure for this campaign.
        $h1 = "axwtexa.ddns.net" ascii wide nocase
        $h2 = "back001xtc.ddns.net" ascii wide nocase

    condition:
        (any of ($cfg, $clip, $build) and 2 of ($s*))
        or (any of ($h*) and 1 of ($s*))
}
