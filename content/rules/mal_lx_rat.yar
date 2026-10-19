/*
    name: Mal_LX_RAT
    family: LX RAT
    author: Dylan Main
    date: 2026-10-19
    description: Identifies LX RAT client components by internal identifiers, with crypter and infrastructure branding treated as corroborating evidence only.
    reference: /families/lx-rat/
*/

rule Mal_LX_RAT
{
    meta:
        author      = "Dylan"
        description = "Identifies common strings for LX RAT"
        confidence  = "medium"
        note        = "Validate against malicious and benign corpora before deploying."

    strings:
        // Strong: internal identifiers unique to the LX client
        $s1 = "LxClient"                  ascii wide
        $s2 = "LX2-EMBED-HKDF"            ascii wide
        $s3 = "LegacyLx2Pbkdf2Iterations" ascii wide
        $s4 = "RmrlxPluginDll"            ascii wide
        $s5 = "LX-CLIENT.app"             ascii wide

        // Weak: infrastructure and crypter branding, shared with other families
        $w1 = "LX-SERVER"                 ascii wide
        $w2 = "LX Protector"              ascii wide

    condition:
        2 of ($s*) or (any of ($s*) and any of ($w*))
}
