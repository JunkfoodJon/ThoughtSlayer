; ThoughtSlayer installer (NSIS 3). Built by package.ps1, which stages the files
; and passes /DVERSION /DSTAGE /DICON /DOUTFILE. Don't run makensis on it by hand.
;
; Installs to Program Files: ThoughtSlayer runs as Administrator, so it must
; live where only Administrators can change it. A user-writable folder would
; let any program swap the exe (or plant a DLL next to it) and get elevated.
; The app keeps its data in <install>\data, protected the same way.
;
; Nothing is removed silently: the uninstaller asks before deleting your data
; or ThoughtSlayer's blocks, and a silent uninstall (/S) keeps both.

Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma

!include MUI2.nsh
!include x64.nsh
!include FileFunc.nsh
!include LogicLib.nsh

!ifndef VERSION
  !error "pass /DVERSION=x.y.z (package.ps1 does)"
!endif
!ifndef STAGE
  !error "pass /DSTAGE=<staged folder> (package.ps1 does)"
!endif
!ifndef ICON
  !error "pass /DICON=<path to thoughtslayer.ico> (package.ps1 does)"
!endif
!ifndef OUTFILE
  !define OUTFILE "ThoughtSlayer-${VERSION}-setup.exe"
!endif

!define APP        "ThoughtSlayer"
!define EXE        "thoughtslayer.exe"
!define PUBLISHER  "JunkfoodJon"
!define URL        "https://github.com/JunkfoodJon/ThoughtSlayer"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ThoughtSlayer"

Name "${APP} ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\${APP}"
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show
BrandingText "${APP} ${VERSION} - MIT License"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName"     "${APP}"
VIAddVersionKey "CompanyName"     "${PUBLISHER}"
VIAddVersionKey "LegalCopyright"  "Copyright (c) 2026 JunkfoodJon. MIT License."
VIAddVersionKey "FileDescription" "${APP} installer"
VIAddVersionKey "FileVersion"     "${VERSION}"
VIAddVersionKey "ProductVersion"  "${VERSION}"

!define MUI_ICON   "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "Install ${APP} ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "ThoughtSlayer watches every connection your computer makes and explains each one in plain words. It never sends your data anywhere.$\r$\n$\r$\nIt needs Administrator rights to see which program owns each connection and to manage firewall rules, so Windows asks each time it starts.$\r$\n$\r$\nThis installer is not code-signed yet, which is why Windows called the publisher unknown. You can check the download against SHA256SUMS.txt on the release page."
!define MUI_FINISHPAGE_RUN "$INSTDIR\${EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Start ThoughtSlayer now"
!define MUI_FINISHPAGE_LINK "Project page, source code and help"
!define MUI_FINISHPAGE_LINK_LOCATION "${URL}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${STAGE}\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

; ── Helpers ──────────────────────────────────────────────────────────

; A running exe can't be opened for writing. Ask the user to quit it rather
; than killing it (killing would lose up to 30 s of unsaved state).
!macro WAIT_NOT_RUNNING UN
Function ${UN}WaitNotRunning
  retry:
    IfFileExists "$INSTDIR\${EXE}" 0 free
    ClearErrors
    FileOpen $0 "$INSTDIR\${EXE}" a
    IfErrors busy
    FileClose $0
    Goto free
  busy:
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "ThoughtSlayer is running. Quit it (right-click the tray icon, then Quit) and click Retry." /SD IDCANCEL IDRETRY retry
    Abort
  free:
FunctionEnd
!macroend
!insertmacro WAIT_NOT_RUNNING ""
!insertmacro WAIT_NOT_RUNNING "un."

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "ThoughtSlayer needs 64-bit Windows 10 or 11." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  ; Upgrading: install over the previous location (keeps its data).
  ReadRegStr $0 HKLM "${UNINST_KEY}" "InstallLocation"
  ${If} $0 != ""
    StrCpy $INSTDIR $0
  ${EndIf}
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

; ── Install ──────────────────────────────────────────────────────────

Section "ThoughtSlayer" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"
  Call WaitNotRunning

  File "${STAGE}\${EXE}"
  File "${STAGE}\README.md"
  File "${STAGE}\LICENSE"
  File "${STAGE}\PRIVACY.md"
  File "${STAGE}\SECURITY.md"
  File "${STAGE}\THIRD_PARTY_NOTICES.md"
  SetOutPath "$INSTDIR\licenses\egui-fonts"
  File "${STAGE}\licenses\egui-fonts\*.txt"
  SetOutPath "$INSTDIR\licenses\fonts"
  File "${STAGE}\licenses\fonts\*.txt"

  ; Map outlines are program content: always the shipped version.
  SetOutPath "$INSTDIR\data\ne_cache"
  File "${STAGE}\data\ne_cache\*.geojson"
  ; Default settings: never overwrite what an earlier install already has.
  SetOutPath "$INSTDIR\data"
  SetOverwrite off
  File "${STAGE}\data\*.json"
  SetOverwrite on

  SetOutPath "$INSTDIR"
  SetShellVarContext all
  CreateShortcut "$SMPROGRAMS\${APP}.lnk" "$INSTDIR\${EXE}" "" "$INSTDIR\${EXE}" 0 SW_SHOWNORMAL "" "Network sentinel: every connection, explained"

  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr   HKLM "${UNINST_KEY}" "DisplayName"          "${APP}"
  WriteRegStr   HKLM "${UNINST_KEY}" "DisplayVersion"       "${VERSION}"
  WriteRegStr   HKLM "${UNINST_KEY}" "Publisher"            "${PUBLISHER}"
  WriteRegStr   HKLM "${UNINST_KEY}" "DisplayIcon"          "$INSTDIR\${EXE}"
  WriteRegStr   HKLM "${UNINST_KEY}" "InstallLocation"      "$INSTDIR"
  WriteRegStr   HKLM "${UNINST_KEY}" "UninstallString"      "$\"$INSTDIR\uninstall.exe$\""
  WriteRegStr   HKLM "${UNINST_KEY}" "QuietUninstallString" "$\"$INSTDIR\uninstall.exe$\" /S"
  WriteRegStr   HKLM "${UNINST_KEY}" "URLInfoAbout"         "${URL}"
  WriteRegStr   HKLM "${UNINST_KEY}" "HelpLink"             "${URL}"
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "${UNINST_KEY}" "EstimatedSize" "$0"
SectionEnd

; ── Uninstall ────────────────────────────────────────────────────────

Section "Uninstall"
  Call un.WaitNotRunning

  ; Blocks stay unless the user says otherwise: silently lifting one could
  ; re-expose them. The app asks (before its file is deleted), because it
  ; holds both kinds: Windows Firewall rules, and its own filtering-platform
  ; blocks, which that window doesn't show and nothing else here can remove.
  IfSilent keep_rules
    ClearErrors
    ExecWait '"$INSTDIR\${EXE}" --remove-blocks' $0
    IfErrors 0 +2
      MessageBox MB_OK|MB_ICONEXCLAMATION "ThoughtSlayer couldn't be started to remove its blocks, so any it made are still in force. Install it again to see and lift them." /SD IDOK
  keep_rules:

  ; The sign-in task (Start with Windows) would point at a file that is gone.
  nsExec::ExecToLog 'schtasks.exe /Delete /TN ThoughtSlayer /F'
  Pop $0

  ; Its kernel event sessions only outlive the app after a crash.
  nsExec::ExecToLog 'logman.exe stop ThoughtSlayerETW -ets'
  Pop $0
  nsExec::ExecToLog 'logman.exe stop ThoughtSlayerETW-File -ets'
  Pop $0

  Delete "$INSTDIR\${EXE}"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\PRIVACY.md"
  Delete "$INSTDIR\SECURITY.md"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
  RMDir /r "$INSTDIR\licenses"

  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Also delete your ThoughtSlayer data in$\r$\n$INSTDIR\data ?$\r$\n$\r$\nThat is your connection history, FRIEND/FOE marks, settings, learned baselines, downloaded threat lists and GeoIP databases, and any startup entries ThoughtSlayer quarantined.$\r$\n$\r$\nNo keeps it, so a later install picks up where you left off." /SD IDNO IDNO keep_data
    RMDir /r "$INSTDIR\data"
  keep_data:

  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  SetShellVarContext all
  Delete "$SMPROGRAMS\${APP}.lnk"
  DeleteRegKey HKLM "${UNINST_KEY}"
SectionEnd
