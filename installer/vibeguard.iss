#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\target\release"
#endif

[Setup]
AppId={{8E7C4E9F-5A3B-4B9E-9A1F-4C6D8E9B2A11}
AppName=VibeGuard
AppVersion={#AppVersion}
AppPublisher=JOJIN JOHN
AppPublisherURL=https://github.com/jojin1709/vibeguard
AppSupportURL=https://github.com/jojin1709/vibeguard/issues
AppUpdatesURL=https://github.com/jojin1709/vibeguard/releases
DefaultDirName={autopf}\VibeGuard
DefaultGroupName=VibeGuard
LicenseFile=..\LICENSE
SetupIconFile=..\assets\vibeguard.ico
UninstallDisplayIcon={app}\vibeguard-gui.exe
OutputDir=..\dist
OutputBaseFilename=VibeGuard-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes
PrivilegesRequired=admin

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "Add VibeGuard to PATH (use `vibeguard` from any terminal)"; GroupDescription: "System Integration:"
Name: "contextmenu"; Description: "Add 'Scan with VibeGuard' to the folder right-click menu"; GroupDescription: "System Integration:"

[Files]
Source: "{#SourceDir}\vibeguard-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\vibeguard.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\VibeGuard"; Filename: "{app}\vibeguard-gui.exe"; IconFilename: "{app}\vibeguard-gui.exe"
Name: "{group}\Uninstall VibeGuard"; Filename: "{uninstallexe}"
Name: "{autodesktop}\VibeGuard"; Filename: "{app}\vibeguard-gui.exe"; IconFilename: "{app}\vibeguard-gui.exe"; Tasks: desktopicon

[Registry]
; Optional Explorer folder right-click menu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\VibeGuard"; ValueType: string; ValueName: ""; ValueData: "Scan with VibeGuard"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Directory\shell\VibeGuard"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\vibeguard-gui.exe"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\VibeGuard\command"; ValueType: string; ValueName: ""; ValueData: """{app}\vibeguard-gui.exe"" ""%1"""; Tasks: contextmenu

Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\VibeGuard"; ValueType: string; ValueName: ""; ValueData: "Scan with VibeGuard"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\VibeGuard"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\vibeguard-gui.exe"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\VibeGuard\command"; ValueType: string; ValueName: ""; ValueData: """{app}\vibeguard-gui.exe"" ""%V"""; Tasks: contextmenu

; Optional PATH entry (HKLM)
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\vibeguard-gui.exe"; Description: "{cm:LaunchProgram,VibeGuard}"; Flags: nowait postinstall skipifsilent

[Code]
function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE,
    'SYSTEM\CurrentControlSet\Control\Session Manager\Environment',
    'Path', OrigPath)
  then begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Param) + ';', ';' + Uppercase(OrigPath) + ';') = 0;
end;
