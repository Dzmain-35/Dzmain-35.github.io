/*
    name: LX_RAT_Client_Strings
    family: LX RAT
    author: Dylan Main
    date: 2026-10-19
    description: Identifies LX RAT / LxBase client components by distinctive branding and internal namespace strings. Research rule - validate before deployment.
    reference: /families/lx-rat/
*/

rule LX_RAT_Client_Strings
{
    meta:
        author      = "Dylan Main"
        date        = "2026-10-19"
        family      = "LX RAT"
        description = "LX RAT (.NET) client components by branding and namespace strings"
        confidence  = "medium"
        note        = "Research rule. Validate against malicious and benign corpora before deploying."

    strings:
        // Client branding - check both ASCII and UTF-16
        $brand1 = "LX-CLIENT.app"              ascii wide
        $brand2 = "LXBASE.exe"                 ascii wide

        // Internal crypto / config identifiers
        $crypt1 = "LX2-EMBED-HKDF"             ascii wide
        $crypt2 = "LegacyLx2Pbkdf2Iterations"  ascii wide
        $crypt3 = "Lx2InfoUtf8"                ascii wide

        // .NET namespaces
        $ns1 = "LxClient.Program.TaskScheduleData" ascii wide
        $ns2 = "LxClient.RMR.ClDataColumn"         ascii wide

        // Plugin transport identifiers
        $plug1 = "RmrlxPluginDllNeeded"        ascii wide
        $plug2 = "RmrlxPluginDllUpload"        ascii wide

    condition:
        uint16(0) == 0x5A4D
        and (
            // Branding alone is weak - require corroboration from a second category
            (any of ($brand*) and any of ($crypt*, $ns*, $plug*))
            or 2 of ($crypt*)
            or all of ($ns*)
            or all of ($plug*)
        )
}
