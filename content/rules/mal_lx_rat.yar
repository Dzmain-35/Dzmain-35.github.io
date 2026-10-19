/*
    name: Mal_LX_RAT
    family: LX RAT
    author: Dylan Main
    date: 2026-10-19
    description: Identifies common strings for LX RAT.
    reference: /families/lx-rat/
*/

rule Mal_LX_RAT
{
    meta:
        author      = "Dylan"
        description = "Identifies common string for LX RAT"

    strings:
        $string1 = "LxClient" nocase
        $string2 = "LX-SERVER"
        $string3 = "LX Protector"
        $string4 = "LX2-EMBED-HKDF"

    condition:
        any of them
}
