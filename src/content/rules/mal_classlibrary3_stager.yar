/*
    name: Mal_ClassLibrary3_Stager
    family: ClassLibrary3 stager
    author: Dylan Main
    date: 2026-12-23
    description: Triage rule for the decoded managed assembly of the ITZ chain, matching its module name, class, entry method and .NET metadata signature. Requires a PE header, so it runs against decoded files and not against the decimal text carrier the assembly arrives in. The same class and method appear in published research on this delivery chain, so a hit identifies a shared loader rather than one operator.
    reference: /families/owljs-loader/
*/

// Triage rule for decoded PE files, not decimal text carriers.
//
// Note on scope: the condition requires the module name string, so a rebuild
// under a different assembly name will not match even though prFVI, Class1 and
// the metadata signature are all present. To survive a rename, relax to:
//     uint16(0) == 0x5a4d and $method and $meta and ($dll or $type)
// Published as authored; the change is the author's to make.
rule Mal_ClassLibrary3_Stager : managed loader
{
    meta:
        description = "ClassLibrary3 managed stager with the prFVI entry method"
        author      = "Dylan Main"
        date        = "2026-12-23"
        family      = "ClassLibrary3 stager"
        campaign    = "ITZ"
        severity    = "high"
        note        = "Shared loader. Identifies the stager, not the operator or the final payload."
        reference   = "https://dmain.co/families/owljs-loader/"

    strings:
        $dll = "ClassLibrary3.dll"
        $type = "Class1" fullword
        $method = "prFVI" fullword
        $meta = "BSJB"

    condition:
        uint16(0) == 0x5a4d and all of them
}
