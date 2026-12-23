/*
    name: Mal_Xgandon_Native
    family: Xgandon
    author: Dylan Main
    date: 2026-12-23
    description: Triage rule for the decoded native x64 payload, requiring the configuration block marker plus three of four protocol and build-path strings. Requires a PE header, so it runs against decoded images and not against the decimal text carrier or a live strings export — use Mal_Xgandon_Memory for those.
    reference: /families/xgandon/
*/

// Triage rule for decoded PE files, not decimal text carriers.
rule Mal_Xgandon_Native : rat
{
    meta:
        description = "Xgandon / BotC2 native payload, decoded"
        author      = "Dylan Main"
        date        = "2026-12-23"
        family      = "Xgandon"
        campaign    = "ITZ"
        severity    = "high"
        note        = "Protocol strings are a developer's feature list. A match proves a capability is compiled in; the BOTCFG values say which features were enabled."
        reference   = "https://dmain.co/families/xgandon/"

    strings:
        $config = "BOTCFG|host="
        $a = "PASSKEY_ENUM_RESPONSE"
        $b = "CLIPPER_LOG"
        $c = "SCREENCAST_STATUS"
        $d = "Xgandon\\BotC2" ascii wide

    condition:
        uint16(0) == 0x5a4d and $config and 3 of ($a,$b,$c,$d)
}
