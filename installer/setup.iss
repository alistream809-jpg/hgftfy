[Setup]
AppName=Titan Antivirus
AppVersion=1.0.0
DefaultDirName={autopf}\Titan Antivirus
DefaultGroupName=Titan Antivirus
OutputDir=..\output
OutputBaseFilename=TitanAV-Setup
ArchitecturesInstallIn64BitMode=x64compatible
[Files]
Source: "..\publish\*"; DestDir: "{app}"; Flags: recursesubdirs
[Icons]
Name: "{group}\Titan Antivirus"; Filename: "{app}\TitanAV.exe"
Name: "{autodesktop}\Titan Antivirus"; Filename: "{app}\TitanAV.exe"
[Run]
Filename: "{app}\TitanAV.exe"; Flags: nowait postinstall skipifsilent
