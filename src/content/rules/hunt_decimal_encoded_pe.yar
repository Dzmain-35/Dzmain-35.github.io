/*
    name: Hunt_Decimal_Encoded_PE
    family: (technique)
    author: Dylan Main
    date: 2026-12-23
    description: Technique rule, not a family signature. Matches a text file whose contents are a Windows executable rendered as comma-separated decimal byte values, starting with 77,90 for the MZ signature. This carrier form defeats rules written for PE headers, because nothing in the file is a PE until it is decoded. Written while analysing the ITZ campaign, where both stages arrived this way, but it is campaign-independent.
    reference: /families/itz-campaign/
*/

rule Hunt_Decimal_Encoded_PE
{
    meta:
        description = "Executable encoded as comma-separated decimal bytes in a text file"
        author      = "Dylan Main"
        date        = "2026-12-23"
        category    = "technique"
        severity    = "informational"
        note        = "Carrier detection. Says nothing about which family is inside — decode the stream and scan the result. Low expected volume, but a numeric data file beginning 77,90 would match, so corroborate before alerting."
        reference   = "https://dmain.co/families/itz-campaign/"

    strings:
        // "77,90," then a long run of decimal byte values: a PE rendered as text.
        $decimal_mz = /^77,90,(\d{1,3},){24,}/

    condition:
        $decimal_mz at 0
}
