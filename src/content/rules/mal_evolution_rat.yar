/*
    name: Mal_Evolution_RAT
    family: Evolution RAT
    author: Dylan Main
    date: 2026-10-22
    description: Identifies the Evolution RAT HVNCInjection component by its embedded build path and internal debug and format strings. Hooking-library, Chrome-flag and masquerade strings are treated as corroborating evidence only.
    reference: /families/evolution-rat/
*/

rule Mal_Evolution_RAT
{
    meta:
        author      = "Dylan Main"
        description = "Identifies Evolution RAT by build-path artifacts and HVNC component strings"
        confidence  = "medium"
        note        = "Built from a single sample's strings. Validate against malicious and benign corpora before deploying. Strings appear as UTF-16 in the managed payload and in process memory, so ascii wide is required."

    strings:
        // Strong: compile-time build-path artifacts and component-specific
        // debug and format strings
        $s1 = "Evolution RAT\\Overlord-Server"                  ascii wide nocase
        $s2 = "HVNCInjection.pdb"                               ascii wide nocase
        $s3 = "CloneProfile: recovered partial clone dir="      ascii wide
        $s4 = "LaunchThread: appId=%d clone=%d lite=%d kill=%d" ascii wide
        $s5 = "hvnc_debug.log"                                  ascii wide nocase
        $s6 = "\\ProgramData\\SniperLogs"                       ascii wide nocase
        $s7 = "\\\\.\\GhostHID"                                 ascii wide nocase

        // Weak: user-mode hooking library, Chrome command-line flag and a
        // masquerade path — all shared with other software
        $w1 = "MinHook could not start"                         ascii wide
        $w2 = "tearing down all hooks"                          ascii wide
        $w3 = "##CFG_START##"                                   ascii wide
        $w4 = "%s\\WindowsDefender.exe"                         ascii wide

    condition:
        2 of ($s*) or (any of ($s*) and any of ($w*))
}
