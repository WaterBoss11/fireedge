Unicode true
!include "LogicLib.nsh"
!include "x64.nsh"
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\FoxEdgeLabsAlpha1"
!define DIR "$LOCALAPPDATA\Programs\FoxEdge Labs"
!define APP "FoxEdge Labs.exe"
!define LINK "$SMPROGRAMS\FoxEdge Labs.lnk"
Name "FoxEdge Labs 2.0 alpha 1"
OutFile "..\dist\FoxEdge-Labs-Setup.exe"
Icon "..\dist\labs.ico"
UninstallIcon "..\dist\labs.ico"
RequestExecutionLevel user
SetCompressor /FINAL zlib
CRCCheck force
AutoCloseWindow true
ShowInstDetails nevershow
ShowUninstDetails nevershow
VIProductVersion "2.0.0.1"
VIAddVersionKey "ProductName" "FoxEdge Labs"
VIAddVersionKey "ProductVersion" "2.0.0.1"
VIAddVersionKey "FileDescription" "FoxEdge Labs test installer"
VIAddVersionKey "FileVersion" "2.0.0-alpha.1"
VIAddVersionKey "LegalCopyright" "FoxEdge contributors"
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

!macro RejectLink PATH
  System::Call 'kernel32::GetFileAttributesW(w "${PATH}") i.r0'
  ${If} $0 != -1
    IntOp $0 $0 & 0x400
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONSTOP "A linked path was found. FoxEdge Labs setup stopped." /SD IDOK
      Abort
    ${EndIf}
  ${EndIf}
!macroend

!macro Guard
  SetShellVarContext current
  SetRegView 64
  StrCpy $INSTDIR "${DIR}"
  !insertmacro RejectLink "$LOCALAPPDATA\Programs"
  !insertmacro RejectLink "$INSTDIR"
  !insertmacro RejectLink "$INSTDIR\Uninstall.exe"
  !insertmacro RejectLink "$INSTDIR\labs.ico"
  !insertmacro RejectLink "${LINK}"
  !include "..\dist\checks.nsh"
  ReadRegStr $1 HKCU "${KEY}" "InstallLocation"
!macroend

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "FoxEdge Labs requires 64-bit Windows." /SD IDOK
    Abort
  ${EndIf}
FunctionEnd

Section "FoxEdge Labs"
  !insertmacro Guard
  ${If} $1 != "$INSTDIR"
    ${If} ${FileExists} "$INSTDIR\*.*"
    ${OrIf} ${FileExists} "${LINK}"
      MessageBox MB_OK|MB_ICONSTOP "The Labs folder or Start shortcut is already in use." /SD IDOK
      Abort
    ${EndIf}
  ${EndIf}
  SetOutPath "$INSTDIR"
  SetOverwrite on
  File /r "..\dist\payload\*"
  File "..\dist\labs.ico"
  ClearErrors
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "${LINK}" "$INSTDIR\${APP}" "" "$INSTDIR\labs.ico"
  WriteRegStr HKCU "${KEY}" "DisplayName" "FoxEdge Labs"
  WriteRegStr HKCU "${KEY}" "DisplayVersion" "2.0.0-alpha.1"
  WriteRegStr HKCU "${KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${KEY}" "DisplayIcon" "$INSTDIR\labs.ico"
  WriteRegStr HKCU "${KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "${KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${KEY}" "NoRepair" 1
  IfErrors 0 +2
    Abort "Windows could not finish registering FoxEdge Labs."
  Exec '"$INSTDIR\${APP}"'
  IfErrors 0 +2
    Abort "Open FoxEdge Labs from Start to finish setup."
SectionEnd

Section "Uninstall"
  !insertmacro Guard
  StrCmp $1 "$INSTDIR" +2
    Abort "FoxEdge Labs is not registered here."
  SetOutPath "$TEMP"
  ClearErrors
  Delete "$INSTDIR\${APP}"
  IfErrors 0 +2
    Abort "Close FoxEdge Labs and run uninstall again."
  !include "..\dist\remove.nsh"
  Delete "${LINK}"
  Delete "$INSTDIR\labs.ico"
  Delete "$INSTDIR\Uninstall.exe"
  DeleteRegKey HKCU "${KEY}"
  RMDir "$INSTDIR"
SectionEnd
