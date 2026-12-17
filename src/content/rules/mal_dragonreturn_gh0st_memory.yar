/*
    name: Mal_DragonReturn_Gh0st_Memory
    family: DragonReturn
    author: Dylan Main
    date: 2026-12-17
    description: Matches the Gh0st derivative recovered from DragonReturn process memory. Requires a hard anchor — the C2 domain or the single-instance lock path — plus two of three component markers covering the VTCP transport and the desktop-capture module. Header-independent, so it runs against memory and string exports as well as files.
    reference: /families/dragonreturn/
*/

rule Mal_DragonReturn_Gh0st_Memory
{
    meta:
        description = "Gh0st branch with VTCP and capture artifacts"
        author      = "Dylan Main"
        date        = "2026-12-17"
        family      = "DragonReturn"
        severity    = "high"
        reference   = "https://dmain.co/families/dragonreturn/"

    strings:
        // Hard anchors. One of these is required.
        $host = "kkxqbh.top" ascii wide nocase
        $lock = "c:\\kkooPPP" ascii wide nocase

        // Component markers. Two of three required.
        $m1 = "vtcp_server.pdb" ascii wide nocase
        $m2 = "CameraUtil.dll" ascii wide nocase
        $m3 = "dsc_getpbmp" ascii wide

    condition:
        ($host or $lock) and 2 of ($m*)
}
