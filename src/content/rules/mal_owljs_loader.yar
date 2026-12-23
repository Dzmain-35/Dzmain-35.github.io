/*
    name: Mal_OwlJS_Loader
    family: OwlJS Loader
    author: Dylan Main
    date: 2026-12-23
    description: Matches the OwlJS JScript template by requiring two repetitions of its commented owl artwork alongside Portuguese padding declarations, a Windows Script Host call and a string-concatenation obfuscation marker. Scans raw JScript source. A hit identifies source code, not successful execution or a final payload. Artwork or filler alone does not match — verified against negative controls.
    reference: /families/owljs-loader/
*/

// Scan raw JScript files. OwlJS is a local template label.
// A hit identifies source code, not successful execution or a final payload.
rule Mal_OwlJS_Loader : js loader
{
    meta:
        description = "Repeated commented owl with Portuguese padding and WSH loader markers"
        author      = "Dylan Main"
        date        = "2026-12-23"
        family      = "OwlJS Loader"
        campaign    = "ITZ"
        severity    = "high"
        note        = "No broad benign corpus has been tested against this rule."
        reference_sha256 = "25a20dd5bc297737e644771dea874d23904f2b446c08861dc195e52e835e02fa"
        reference   = "https://dmain.co/families/owljs-loader/"

    strings:
        $owl = /\/\/[ \t]*,___,[ \t]*\r?\n[ \t]*\/\/[ \t]*\(O,O\)[ \t]*\r?\n[ \t]*\/\/[ \t]*\/\)_\)[ \t]*\r?\n[ \t]*\/\/[ \t]*""-""-/ ascii wide
        $pad1 = "var nomeCliente" ascii wide
        $pad2 = "var totalPedidos" ascii wide
        $pad3 = "var tempoLimite" ascii wide
        $pad4 = "var portaServidor" ascii wide
        $pad5 = "Usando vari" ascii wide
        $host1 = "WScript.ScriptFullName" ascii wide nocase
        $host2 = "WScript.Quit" ascii wide nocase
        $host3 = ".ShellExecute" ascii wide nocase
        $obf1 = /"Active"\s*\+\s*"XOb"\s*\+\s*"ject"/ ascii wide nocase
        $obf2 = /"wscr"\s*\+\s*"ipt"/ ascii wide nocase
        $obf3 = /"powe"\s*\+\s*"rsh"/ ascii wide nocase
        $obf4 = ".replace(/9999/g" ascii wide

    condition:
        #owl >= 2 and 3 of ($pad*) and any of ($host*) and any of ($obf*)
}
