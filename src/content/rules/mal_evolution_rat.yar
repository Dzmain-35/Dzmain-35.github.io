/*
    name: Mal_Evolution_RAT
    family: Evolution RAT
    author: Dylan Main
    date: 2026-12-23
    description: Identifies the Evolution RAT HVNCInjection component by its embedded build path and internal debug and format strings. Hooking-library, Chrome-flag and masquerade strings are treated as corroborating evidence only. Header-independent and ascii wide, so it runs against process memory — which is where it matched on the December 2026 sample.
    reference: /families/evolution-rat/
*/

rule Mal_Evolution_RAT
{
    meta:
        author      = "Dylan Main"
        description = "Identifies Evolution RAT by build-path artifacts and HVNC component strings"
        date        = "2026-12-23"
        confidence  = "medium"
        note        = "Built from one sample (Oct 2026) and extended from a second (Dec 2026). Matched in live RegSvcs.exe process memory on the December sample, which validates the memory path. Still untested against a benign corpus — do that before fleet deployment. Strings appear as UTF-16 in the managed payload and in process memory, so ascii wide is required."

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

        // Added from the December 2026 sample, recovered from RegSvcs.exe
        // memory. The PID fields are unfilled format placeholders: these match
        // the message templates compiled into the binary, not logged events.
        $s8  = "LaunchInjected: DLL injected into PID %u"       ascii wide
        $s9  = "PE64 injected PID=%lu base=0x%llX"              ascii wide
        $s10 = "HVNCInjection.x64.dll"                          ascii wide nocase
        $s11 = "hvnc_injection.dll"                             ascii wide nocase

        // Weak: user-mode hooking library, Chrome command-line flag and a
        // masquerade path — all shared with other software
        $w1 = "MinHook could not start"                         ascii wide
        $w2 = "tearing down all hooks"                          ascii wide
        $w3 = "##CFG_START##"                                   ascii wide
        $w4 = "%s\\WindowsDefender.exe"                         ascii wide

    condition:
        2 of ($s*) or (any of ($s*) and any of ($w*))
}
