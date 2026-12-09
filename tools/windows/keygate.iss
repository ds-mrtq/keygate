; KeyGate-Setup-<version>-<arch>.exe: per-user Windows installer for kg.exe and kgw.exe (no
; administrator rights). Build it with tools/windows/build-setup.ps1, which runs ISCC with:
;   /DAppVer=<tag or dev-sha> /DNumVer=<x.y.z> /DArch=amd64|arm64 /DBinDir=<dir with kg.exe, kgw.exe>
;   /DOutDir=<output dir> [/DSign /Skg=<signtool command with $f>]
;
; Installs to %LOCALAPPDATA%\Programs\KeyGate (where install.ps1 installs), adds it to the user
; PATH, registers the Scheduled Task "KeyGate broker" (kgw.exe tray; agents restart the broker with
; Start-ScheduledTask) through keygate-windows.ps1, with a sign-in trigger when "autostart" is
; ticked, and creates the KeyGate shortcuts (kgw.exe start). An upgrade closes the running tray
; first and starts the task again afterwards. The uninstaller stops the broker and removes the
; task, the shortcuts and the PATH entry; it never touches the vault (%USERPROFILE%\.keygate or
; KG_HOME). This file is UTF-8 with a BOM, which ISCC needs for the Vietnamese messages.

#ifndef AppVer
  #define AppVer "dev"
#endif
#ifndef NumVer
  #define NumVer "0.0.0"
#endif
#ifndef Arch
  #define Arch "amd64"
#endif
#ifndef BinDir
  #error Define BinDir: the directory holding kg.exe and kgw.exe
#endif
#ifndef OutDir
  #define OutDir "."
#endif

[Setup]
AppId={{0D3F6728-078F-4660-9723-5BF5BC13706E}
AppName=KeyGate
AppVersion={#AppVer}
AppVerName=KeyGate {#AppVer}
AppPublisher=ds-mrtq
AppPublisherURL=https://github.com/ds-mrtq/keygate
AppSupportURL=https://github.com/ds-mrtq/keygate/issues
AppUpdatesURL=https://github.com/ds-mrtq/keygate/releases
VersionInfoVersion={#NumVer}
VersionInfoProductName=KeyGate
VersionInfoDescription=KeyGate Setup
DefaultDirName={localappdata}\Programs\KeyGate
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=no
PrivilegesRequired=lowest
UsePreviousTasks=yes
ChangesEnvironment=yes
CloseApplications=no
RestartApplications=no
MinVersion=10.0
#if Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
LicenseFile=..\..\LICENSE
SetupIconFile=..\..\docs\brand\keygate.ico
UninstallDisplayIcon={app}\keygate.ico
UninstallDisplayName=KeyGate
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
OutputDir={#OutDir}
OutputBaseFilename=KeyGate-Setup-{#AppVer}-{#Arch}
#ifdef Sign
SignTool=kg
SignedUninstaller=yes
#endif

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "vi"; MessagesFile: "Vietnamese.isl"

[CustomMessages]
en.AutostartTask=Start KeyGate when I sign in to Windows
vi.AutostartTask=Khởi động KeyGate cùng Windows
en.DesktopTask=Create a desktop shortcut
vi.DesktopTask=Tạo shortcut trên Desktop
en.ShortcutComment=Start the KeyGate broker (notification area)
vi.ShortcutComment=Bật broker KeyGate (khay hệ thống)
en.LaunchNow=Start KeyGate now
vi.LaunchNow=Bật KeyGate ngay
en.TaskFailed=Could not register the Scheduled Task "KeyGate broker" (exit code %1). KeyGate is installed; the shortcut starts the tray directly. Details: %2
vi.TaskFailed=Không đăng ký được Scheduled Task "KeyGate broker" (mã thoát %1). KeyGate đã cài; shortcut sẽ bật khay trực tiếp. Chi tiết: %2

[Tasks]
Name: "autostart"; Description: "{cm:AutostartTask}"
Name: "desktopicon"; Description: "{cm:DesktopTask}"

[Files]
Source: "{#BinDir}\kg.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\kgw.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "keygate-windows.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\docs\brand\keygate.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[InstallDelete]
; Unticking the desktop task on an upgrade removes the shortcut an earlier install created.
Type: files; Name: "{userdesktop}\KeyGate.lnk"; Tasks: not desktopicon

[Icons]
Name: "{userprograms}\KeyGate"; Filename: "{app}\kgw.exe"; Parameters: "start"; WorkingDir: "{app}"; IconFilename: "{app}\keygate.ico"; Comment: "{cm:ShortcutComment}"
Name: "{userdesktop}\KeyGate"; Filename: "{app}\kgw.exe"; Parameters: "start"; WorkingDir: "{app}"; IconFilename: "{app}\keygate.ico"; Comment: "{cm:ShortcutComment}"; Tasks: desktopicon

[Run]
Filename: "{app}\kgw.exe"; Parameters: "start"; Description: "{cm:LaunchNow}"; Flags: postinstall nowait skipifsilent; Check: OfferLaunch

[UninstallDelete]
Type: files; Name: "{app}\*.old"
Type: files; Name: "{app}\keygate-windows.log"

[Code]
const
  TrayClass = 'KeyGateTray';
  TaskName = 'KeyGate broker';
  WM_CLOSE = $0010;

var
  BrokerWasRunning: Boolean;

{ Closes every KeyGate tray (its window is class KeyGateTray); the broker then shuts down cleanly.
  True when one was running. }
function StopBroker: Boolean;
var
  I: Integer;
begin
  Result := FindWindowByClassName(TrayClass) <> 0;
  I := 0;
  while (FindWindowByClassName(TrayClass) <> 0) and (I < 150) do begin
    PostMessage(FindWindowByClassName(TrayClass), WM_CLOSE, 0, 0);
    Sleep(100);
    I := I + 1;
  end;
  if Result then
    Sleep(1000); { the process exits shortly after its window }
end;

function VaultHome: String;
begin
  Result := GetEnv('KG_HOME');
  if Result = '' then
    Result := ExpandConstant('{%USERPROFILE}\.keygate');
end;

function OfferLaunch: Boolean;
begin
  { A fresh machine needs `kg init` first; an upgrade restarts the broker by itself. }
  Result := (not BrokerWasRunning) and FileExists(AddBackslash(VaultHome) + 'device.json');
end;

{ Runs keygate-windows.ps1 from the install directory with Windows PowerShell, hidden; its output
  goes to keygate-windows.log there. }
function RunHelper(Params: String; var Code: Integer): Boolean;
var
  Script, LogFile: String;
begin
  Script := ExpandConstant('{app}\keygate-windows.ps1');
  LogFile := ExpandConstant('{app}\keygate-windows.log');
  Result := Exec(ExpandConstant('{sys}\cmd.exe'),
    '/d /c ""' + ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe') +
    '" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script + '" ' + Params +
    ' > "' + LogFile + '" 2>&1"', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

function HelperLog: String;
var
  S: AnsiString;
begin
  if LoadStringFromFile(ExpandConstant('{app}\keygate-windows.log'), S) then
    Result := Trim(String(S))
  else
    Result := '';
end;

function SameDir(A, B: String): Boolean;
begin
  Result := CompareText(RemoveBackslashUnlessRoot(Trim(A)), RemoveBackslashUnlessRoot(Trim(B))) = 0;
end;

{ Adds Dir to, or removes it from, the user PATH (HKCU\Environment, REG_EXPAND_SZ). Other entries
  are left as they are. }
procedure ChangeUserPath(Dir: String; Add: Boolean);
var
  Path, Rest, Entry, NewPath: String;
  P: Integer;
  Found: Boolean;
begin
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', Path) then
    Path := '';
  Rest := Path;
  NewPath := '';
  Found := False;
  while Rest <> '' do begin
    P := Pos(';', Rest);
    if P = 0 then begin
      Entry := Rest;
      Rest := '';
    end else begin
      Entry := Copy(Rest, 1, P - 1);
      Delete(Rest, 1, P);
    end;
    if Trim(Entry) = '' then
      Continue;
    if SameDir(Entry, Dir) then begin
      Found := True;
      if not Add then
        Continue;
    end;
    if NewPath <> '' then
      NewPath := NewPath + ';';
    NewPath := NewPath + Entry;
  end;
  if Add = Found then
    Exit; { already there, or nothing to remove }
  if Add then begin
    if NewPath <> '' then
      NewPath := NewPath + ';';
    NewPath := NewPath + Dir;
  end;
  if not RegWriteExpandStringValue(HKCU, 'Environment', 'Path', NewPath) then
    Log('Could not write the user PATH');
end;

{ A running exe cannot be overwritten but can be renamed (install.ps1 does the same). }
procedure MoveAside(Name: String);
var
  F: String;
begin
  F := ExpandConstant('{app}\') + Name;
  DeleteFile(F + '.old');
  if FileExists(F) and not RenameFile(F, F + '.old') then
    Log('Could not move ' + F + ' aside');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  BrokerWasRunning := StopBroker;
  MoveAside('kg.exe');
  MoveAside('kgw.exe');
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
  Autostart: String;
begin
  if CurStep <> ssPostInstall then
    Exit;
  ChangeUserPath(ExpandConstant('{app}'), True);
  if WizardIsTaskSelected('autostart') then
    Autostart := 'On'
  else
    Autostart := 'Off';
  if not RunHelper('-Action Register -Autostart ' + Autostart, Code) then
    SuppressibleMsgBox(FmtMessage(CustomMessage('TaskFailed'), [IntToStr(Code), HelperLog]), mbError, MB_OK, IDOK);
  DeleteFile(ExpandConstant('{app}\kg.exe.old'));
  DeleteFile(ExpandConstant('{app}\kgw.exe.old'));
  if BrokerWasRunning then
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/run /tn "' + TaskName + '"', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep <> usUninstall then
    Exit;
  StopBroker;
  if not RunHelper('-Action Unregister', Code) then
    Log('keygate-windows.ps1 -Action Unregister failed: ' + IntToStr(Code) + ' ' + HelperLog);
  ChangeUserPath(ExpandConstant('{app}'), False);
end;
