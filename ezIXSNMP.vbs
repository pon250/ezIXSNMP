Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
baseName = fso.GetBaseName(WScript.ScriptFullName)
ps1Path = fso.BuildPath(scriptDir, baseName & ".ps1")

If Not fso.FileExists(ps1Path) Then
    MsgBox baseName & ".ps1 が見つかりません:" & vbCrLf & ps1Path, vbExclamation, baseName
    WScript.Quit 1
End If

' 0 = hide console (normal use)
' 1 = show console (debug)
consoleMode = 0

' -EzIXSNMPChild prevents the PS1 from waiting for console input after the GUI closes.
sh.Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File """ & ps1Path & """ -EzIXSNMPChild", consoleMode, False
