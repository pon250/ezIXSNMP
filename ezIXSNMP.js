// ==========================================
// Setting: 0 = hidden / 1 = show console
var console_mode = 0;
// ==========================================

var fso = new ActiveXObject("Scripting.FileSystemObject");
var sh = new ActiveXObject("WScript.Shell");

var scriptDir = fso.GetParentFolderName(WScript.ScriptFullName);
var baseName = fso.GetBaseName(WScript.ScriptFullName);
var ps1Path = fso.BuildPath(scriptDir, baseName + ".ps1");

if (!fso.FileExists(ps1Path)) {
    sh.Popup("File not found:\n" + ps1Path, 0, "Error", 48);
    WScript.Quit(1);
}

var command = 'powershell.exe -NoProfile -ExecutionPolicy Bypass ';

if (console_mode === 1) {
    command += '-NoExit -STA -File "' + ps1Path + '"';
    sh.Run(command, 1, false);
} else {
    command += '-STA -File "' + ps1Path + '"';
    sh.Run(command, 0, false);
}
