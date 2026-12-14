// Regole di esempio (prudenti). Aggiungi qui i tuoi file .yar/.yara, anche in sottocartelle.
// Metadati letti dall'app: description, severity (critica|alta|media|bassa|info).

rule EICAR_test {
  meta: description = "File di prova antivirus EICAR (innocuo)" severity = "bassa"
  strings: $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
  condition: $e
}

rule Webshell_PHP_generica {
  meta: description = "Possibile web shell PHP: esecuzione di comandi da parametri della richiesta" severity = "alta"
  strings: $php = "<?php" nocase
           $g = /(eval|assert|system|passthru|shell_exec|exec)\s*\(\s*(base64_decode\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE)/ nocase
  condition: $php and $g
}

rule PowerShell_download_cradle {
  meta: description = "Script che scarica ed esegue codice (PowerShell download cradle)" severity = "alta"
  strings: $a = "IEX" nocase
           $b = "DownloadString" nocase
           $c = "New-Object Net.WebClient" nocase
           $d = "-EncodedCommand" nocase
           $e = "FromBase64String" nocase
  condition: ($b and ($a or $c)) or ($d and $e)
}

rule Office_macro_autoexec {
  meta: description = "Documento Office con macro che si avviano da sole e usano comandi di sistema" severity = "alta"
  strings: $ole = { D0 CF 11 E0 A1 B1 1A E1 }
           $zip = { 50 4B 03 04 }
           $auto1 = "AutoOpen" nocase
           $auto2 = "Document_Open" nocase
           $auto3 = "Workbook_Open" nocase
           $sh1 = "Shell" nocase
           $sh2 = "WScript.Shell" nocase
           $sh3 = "CreateObject" nocase
  condition: ($ole at 0 or $zip at 0) and any of ($auto*) and any of ($sh*)
}

rule Mimikatz_stringhe {
  meta: description = "Stringhe tipiche di Mimikatz (furto di credenziali)" severity = "critica"
  strings: $a = "sekurlsa::logonpasswords" nocase
           $b = "gentilkiwi" nocase
           $c = "mimikatz" nocase
  condition: 2 of them
}

rule Eseguibile_Windows_in_non_eseguibile {
  meta: description = "File PE (programma Windows) con estensione che non lo è: tecnica per nascondere un eseguibile" severity = "media"
  condition: uint16(0) == 0x5A4D and extension matches /^(txt|jpg|jpeg|png|gif|pdf|doc|docx|xls|xlsx|css|ico|bmp)$/i
}
