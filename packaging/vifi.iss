; Inno Setup script. Build with:  iscc /DAppVersion=0.1.0 packaging\vifi.iss
; Expects the staged release folder at dist\vifi-installed\
#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

[Setup]
AppId={{6F1C5A3E-8D2B-4E7A-9C41-5B7D3A2F1EA0}
AppName=ViFi
AppVersion={#AppVersion}
AppPublisher=whyumar
AppPublisherURL=https://github.com/whyumar/vifi
DefaultDirName={autopf}\ViFi
DefaultGroupName=ViFi
UninstallDisplayIcon={app}\vifi.exe
OutputDir=..\dist
OutputBaseFilename=ViFi-{#AppVersion}-setup
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
MinVersion=10.0
WizardStyle=modern
DisableProgramGroupPage=yes

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "..\dist\vifi-installed\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\ViFi"; Filename: "{app}\vifi.exe"
Name: "{autodesktop}\ViFi"; Filename: "{app}\vifi.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\vifi.exe"; Description: "Start ViFi"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Remove the persistent kill-switch filters so uninstalling never leaves the network blocked.
Filename: "{app}\vifi.exe"; Parameters: "--remove-protection"; Flags: runhidden; RunOnceId: "RemoveProtection"
