
rule Packstation_Test_Last_Rule
{
  strings:
    $marker = "PACKSTATION-HARMLESS-LAST-RULE"
  condition:
    $marker
}
