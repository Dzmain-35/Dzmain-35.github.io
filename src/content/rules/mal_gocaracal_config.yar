/*
    name: Mal_GoCaracal_Config
    family: GoCaracal
    author: Dylan Main
    date: 2026-12-21
    description: Matches the GoCaracal endpoint configuration in either of the two forms observed in process memory — the assembled Base64 value and its decoded plaintext — or the three separated Base64 fragments recovered from the earlier build. Header-independent, so it runs against memory and string exports as well as files. The configuration is campaign-specific: a hit identifies this endpoint, not the family in general, and will go stale when the operator changes infrastructure.
    reference: /families/gocaracal/
*/

rule Mal_GoCaracal_Config
{
    meta:
        description = "GoCaracal endpoint configuration, assembled or fragmented"
        author      = "Dylan Main"
        date        = "2026-12-21"
        family      = "GoCaracal"
        severity    = "high"
        note        = "Campaign-specific. Matches one endpoint configuration; expect it to expire when infrastructure rotates. A hit proves the configuration is resident, not that a C2 session succeeded."
        reference   = "https://dmain.co/families/gocaracal/"

    strings:
        // Assembled configuration, as recovered from the December build.
        $cfg_b64   = "dGNwfDg1LjE5Mi4zMC4yMjd8NTA1MA==" ascii wide
        $cfg_plain = "tcp|85.192.30.227|5050" ascii wide

        // The same value split across three records in the November build.
        // Required together — the third fragment alone is four characters of
        // Base64 and far too common to carry a match.
        $f1 = "dGNwfDg1LjE5" ascii wide
        $f2 = "Mi4zMC4yMjd8" ascii wide
        $f3 = "NTA1MA==" ascii wide

    condition:
        any of ($cfg*) or all of ($f*)
}
