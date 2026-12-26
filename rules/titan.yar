rule Titan_EncodedPowerShell {
  strings: $a = "powershell" nocase  $b = /-(enc|encodedcommand) +[A-Za-z0-9+\/]{40}/ nocase
  condition: filesize < 2MB and all of them }
rule Titan_ShadowCopyDelete {
  strings: $a = "vssadmin delete shadows" nocase  $b = "wmic shadowcopy delete" nocase
  condition: filesize < 10MB and any of them }
rule Titan_ProcessInjection {
  strings: $a = "VirtualAllocEx"  $b = "WriteProcessMemory"  $c = "CreateRemoteThread"
  condition: uint16(0) == 0x5A4D and all of them }
rule Titan_DownloadAndRun {
  strings: $a = "DownloadString" nocase  $b = "IEX" fullword nocase
  condition: filesize < 1MB and all of them }
