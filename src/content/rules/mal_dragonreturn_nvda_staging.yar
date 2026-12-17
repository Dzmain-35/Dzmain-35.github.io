/*
    name: Mal_DragonReturn_NVDA_Staging
    family: DragonReturn
    author: Dylan Main
    date: 2026-12-17
    description: Matches DragonReturn's NVDA sideloading stage by requiring the MixedSvc service-creation command alongside NVDA injection exports. The NVDA strings alone appear in legitimate NV Access installations and are not sufficient on their own — the service command is what makes a hit meaningful. Header-independent, so it runs against memory and string exports as well as files.
    reference: /families/dragonreturn/
*/

rule Mal_DragonReturn_NVDA_Staging
{
    meta:
        description = "NVDA loader with MixedSvc staging artifacts"
        author      = "Dylan Main"
        date        = "2026-12-17"
        family      = "DragonReturn"
        severity    = "high"
        reference   = "https://dmain.co/families/dragonreturn/"

    strings:
        // Legitimate NVDA remote-injection export. Present in every stock
        // NV Access install — never an indicator by itself.
        $a = "injection_initialize" ascii wide

        // Staged host binary, written to the Windows Media Player directory.
        $b = "Mixed Reality.exe" ascii wide nocase

        // Service creation. This is the discriminator.
        $c = "sc create MixedSvc" ascii wide nocase

        // Secondary staged file.
        $d = "windows\\background.jpg" ascii wide nocase

    condition:
        $a and $c and ($b or $d)
}
