; Installer for Windows. Build: makensis -DVERSION=1.2.3 -DFILES=<folder with the program files> -DOUT=<setup.exe> omnivault.nsi
;
; It runs with the rights of the user. Only the copying for all users is done by a second, silent run of the same installer
; with administrator rights; what belongs to the user, such as the answer about updates, stays with the first one.
; Silent: /S, with /CURRENTUSER (default) or /ALLUSERS, and /UPDATES=auto|notify|off. Without the last one the app asks at
; its first start. Exit codes: 3 = installed in the other way, or the app to remove is running, 4 = the files could not be
; put in place, 5 = no administrator rights. /LANG=1031 and the like choose the language, by the number that Windows gives it.
Unicode true
!include MUI2.nsh
!include nsDialogs.nsh
!include LogicLib.nsh
!include FileFunc.nsh
!include x64.nsh

!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\OmniVault"
!define APP "omnivault-app.exe"

Name "OmniVault"
OutFile "${OUT}"
RequestExecutionLevel user
SetCompressor /SOLID lzma
ManifestDPIAware true
BrandingText "OmniVault ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey ProductName "OmniVault"
VIAddVersionKey FileDescription "OmniVault Setup"
VIAddVersionKey FileVersion "${VERSION}"
VIAddVersionKey ProductVersion "${VERSION}"
VIAddVersionKey LegalCopyright "MPL-2.0"

Var Mode      ; user, all or empty
Var Updates   ; auto, notify, off or empty
Var Ask       ; 1 = the question about updates is still open
Var Done      ; 1 = the run with administrator rights has copied the files
Var First
Var Second
Var Third

!define MUI_ICON "..\crates\app\icons\icon.ico"
!define MUI_UNICON "..\crates\app\icons\icon.ico"
Page custom ModePage ModeLeave
Page custom UpdatePage UpdateLeave
!insertmacro MUI_PAGE_INSTFILES
!define MUI_WELCOMEFINISHPAGE_BITMAP side.bmp
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP}"
!insertmacro MUI_PAGE_FINISH
!define MUI_UNCONFIRMPAGE_TEXT_TOP "$(UnKeep)"
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "German"
!insertmacro MUI_LANGUAGE "Spanish"
!insertmacro MUI_LANGUAGE "French"
!insertmacro MUI_LANGUAGE "Italian"
!insertmacro MUI_LANGUAGE "PortugueseBR"
!insertmacro MUI_LANGUAGE "Japanese"
!insertmacro MUI_LANGUAGE "SimpChinese"
!include texts.nsh

!macro IsAdmin out
  UserInfo::GetAccountType
  Pop ${out}
!macroend

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "OmniVault needs a 64-bit Windows." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  SetRegView 64
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/ALLUSERS" $1
  ${IfNot} ${Errors}
    StrCpy $Mode all
  ${EndIf}
  ClearErrors
  ${GetOptions} $0 "/CURRENTUSER" $1
  ${IfNot} ${Errors}
    StrCpy $Mode user
  ${EndIf}
  ClearErrors
  ${GetOptions} $0 "/UPDATES=" $1
  ${If} $1 == auto
  ${OrIf} $1 == notify
  ${OrIf} $1 == off
    StrCpy $Updates $1
  ${EndIf}
  ClearErrors
  ${GetOptions} $0 "/LANG=" $1
  ${IfNot} ${Errors}
    StrCpy $LANGUAGE $1
  ${EndIf}
  Call Existing
  ${If} $Mode == ""
    StrCpy $Mode $0
  ${EndIf}
  InitPluginsDir
  SetOutPath "$PLUGINSDIR\app"
  File "${FILES}\*.*"
  SetOutPath "$PLUGINSDIR"
  ${If} ${Silent}
    ${If} $Mode == ""
      StrCpy $Mode user
    ${EndIf}
    ${If} $0 != ""
    ${AndIf} $0 != $Mode
      SetErrorLevel 3
      Quit
    ${EndIf}
  ${Else}
    ${If} $Updates == ""
      nsExec::Exec '"$PLUGINSDIR\app\${APP}" --update-question'
      Pop $1
      ${If} $1 == 0
        StrCpy $Ask 1
      ${EndIf}
    ${EndIf}
  ${EndIf}
  Call Folder
FunctionEnd

; $0 = how OmniVault is installed now: user, all or empty
Function Existing
  StrCpy $0 ""
  ReadRegStr $1 HKCU "${KEY}" "InstallLocation"
  ${If} $1 != ""
    StrCpy $0 user
  ${EndIf}
  ReadRegStr $1 HKLM "${KEY}" "InstallLocation"
  ${If} $1 != ""
    StrCpy $0 all
  ${EndIf}
FunctionEnd

; The places are fixed: only in the program folder of Windows are the files protected from other programs.
Function Folder
  ${If} $Mode == all
    SetShellVarContext all
    StrCpy $INSTDIR "$PROGRAMFILES64\OmniVault"
  ${Else}
    SetShellVarContext current
    StrCpy $INSTDIR "$LOCALAPPDATA\Programs\OmniVault"
  ${EndIf}
FunctionEnd

!macro Option var y label text
  ${NSD_CreateRadioButton} 0 ${y}u 100% 11u "${label}"
  Pop ${var}
  ${NSD_CreateLabel} 12u $R9u 285u 26u "${text}"
  Pop $R8
!macroend
!define Option "!insertmacro Option"

Function ModePage
  !insertmacro MUI_HEADER_TEXT "$(ModeTitle)" "$(ModeSub)"
  nsDialogs::Create 1018
  Pop $0
  StrCpy $R9 14
  ${Option} $First 2 "$(ModeAll)" "$(ModeAllText)"
  StrCpy $R9 62
  ${Option} $Second 50 "$(ModeUser)" "$(ModeUserText)"
  ${If} $Mode == all
    ${NSD_Check} $First
  ${ElseIf} $Mode == user
    ${NSD_Check} $Second
  ${Else}
    Call NothingChosen
    ${NSD_OnClick} $First Chosen
    ${NSD_OnClick} $Second Chosen
  ${EndIf}
  nsDialogs::Show
FunctionEnd

; No option is preselected, and Next waits for a choice. Windows selects an option that gets the focus, so the focus goes
; to a button.
Function NothingChosen
  GetDlgItem $0 $HWNDPARENT 1
  EnableWindow $0 0
  GetDlgItem $0 $HWNDPARENT 2
  SendMessage $HWNDPARENT ${WM_NEXTDLGCTL} $0 1
FunctionEnd

Function Chosen
  Pop $0
  GetDlgItem $0 $HWNDPARENT 1
  EnableWindow $0 1
FunctionEnd

Function ModeLeave
  ${NSD_GetState} $First $0
  ${NSD_GetState} $Second $1
  ${If} $0 == ${BST_CHECKED}
    StrCpy $2 all
  ${ElseIf} $1 == ${BST_CHECKED}
    StrCpy $2 user
  ${Else}
    Abort
  ${EndIf}
  Call Existing
  ${If} $0 != ""
  ${AndIf} $0 != $2
    MessageBox MB_ICONINFORMATION "$(Other)"
    Abort
  ${EndIf}
  StrCpy $Mode $2
  Call Folder
  ${If} $Ask != 1
    Call Begin
  ${EndIf}
FunctionEnd

Function UpdatePage
  ${If} $Ask != 1
    Abort
  ${EndIf}
  !insertmacro MUI_HEADER_TEXT "$(UpTitle)" "$(UpSub)"
  nsDialogs::Create 1018
  Pop $0
  StrCpy $R9 11
  ${If} $Mode == all
    ${Option} $First 0 "$(UpAuto)" "$(UpAutoAll)"
  ${Else}
    ${Option} $First 0 "$(UpAuto)" "$(UpAutoUser)"
  ${EndIf}
  StrCpy $R9 50
  ${Option} $Second 39 "$(UpNotify)" "$(UpNotifyText)"
  StrCpy $R9 89
  ${Option} $Third 78 "$(UpOff)" "$(UpOffText)"
  ${NSD_CreateLabel} 0 117u 100% 23u "$(UpPrivacy)"
  Pop $0
  ${If} $Updates == auto
    ${NSD_Check} $First
  ${ElseIf} $Updates == notify
    ${NSD_Check} $Second
  ${ElseIf} $Updates == off
    ${NSD_Check} $Third
  ${Else}
    Call NothingChosen
    ${NSD_OnClick} $First Chosen
    ${NSD_OnClick} $Second Chosen
    ${NSD_OnClick} $Third Chosen
  ${EndIf}
  nsDialogs::Show
FunctionEnd

Function UpdateLeave
  ${NSD_GetState} $First $0
  ${NSD_GetState} $Second $1
  ${NSD_GetState} $Third $2
  ${If} $0 == ${BST_CHECKED}
    StrCpy $Updates auto
  ${ElseIf} $1 == ${BST_CHECKED}
    StrCpy $Updates notify
  ${ElseIf} $2 == ${BST_CHECKED}
    StrCpy $Updates off
  ${Else}
    Abort
  ${EndIf}
  Call Begin
FunctionEnd

; Before the first change: OmniVault must not run, and for all users Windows asks for the rights. After a refusal the page
; stays, and nothing has changed.
Function Begin
  ${Do}
    nsExec::Exec '"$PLUGINSDIR\app\${APP}" --is-running'
    Pop $0
    ${If} $0 != 0
      ${Break}
    ${EndIf}
    ${If} ${Cmd} `MessageBox MB_ICONEXCLAMATION|MB_RETRYCANCEL "$(Running)" IDCANCEL`
      Abort
    ${EndIf}
  ${Loop}
  !insertmacro IsAdmin $0
  ${If} $Mode == all
  ${AndIf} $0 != Admin
    Call Elevated
    ${If} $Done != 1
      MessageBox MB_ICONEXCLAMATION "$(Refused)"
      Abort
    ${EndIf}
  ${EndIf}
FunctionEnd

Function Elevated
  ClearErrors
  ExecShellWait "runas" "$EXEPATH" "/S /ALLUSERS"
  ${IfNot} ${Errors}
    ; the exit code is not passed on, so the result itself is checked
    nsExec::ExecToStack '"$INSTDIR\${APP}" --print-version'
    Pop $0
    Pop $1
    StrLen $2 "${VERSION}"
    StrCpy $1 $1 $2
    ${If} $0 == 0
    ${AndIf} $1 == "${VERSION}"
      StrCpy $Done 1
    ${EndIf}
  ${EndIf}
FunctionEnd

!macro Register root
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr ${root} "${KEY}" "DisplayName" "OmniVault"
  WriteRegStr ${root} "${KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr ${root} "${KEY}" "DisplayIcon" "$INSTDIR\${APP}"
  WriteRegStr ${root} "${KEY}" "Publisher" "OmniVault"
  WriteRegStr ${root} "${KEY}" "URLInfoAbout" "https://omnivau.lt"
  WriteRegStr ${root} "${KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr ${root} "${KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr ${root} "${KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD ${root} "${KEY}" "NoModify" 1
  WriteRegDWORD ${root} "${KEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  WriteRegDWORD ${root} "${KEY}" "EstimatedSize" $0
!macroend

Section
  ${If} $Done != 1
    !insertmacro IsAdmin $0
    ${If} $Mode == all
    ${AndIf} $0 != Admin
      Call Elevated ; a silent installation for all users
      ${If} $Done != 1
        SetErrorLevel 5
        Abort "$(Refused)"
      ${EndIf}
    ${Else}
      SetOutPath "$INSTDIR"
      SetOutPath "$PLUGINSDIR"
      ; the app puts the files in place itself, so that an interruption leaves an app that starts
      nsExec::ExecToLog '"$PLUGINSDIR\app\${APP}" --install-files "$INSTDIR"'
      Pop $0
      ${If} $0 != 0
        RMDir "$INSTDIR"
        SetErrorLevel 4
        MessageBox MB_ICONSTOP "$(Failed)" /SD IDOK
        Abort "$(Failed)"
      ${EndIf}
      CreateShortcut "$SMPROGRAMS\OmniVault.lnk" "$INSTDIR\${APP}"
      ${If} $Mode == all
        !insertmacro Register HKLM
      ${Else}
        !insertmacro Register HKCU
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ${If} $Updates != ""
    nsExec::Exec '"$INSTDIR\${APP}" --set-updates $Updates'
    Pop $0
  ${EndIf}
  ${IfNot} ${Silent}
    ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
    ReadRegStr $1 HKCU "Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
    ${If} $0$1 == ""
    ${AndIf} ${Cmd} `MessageBox MB_ICONQUESTION|MB_YESNO "$(WebView)" IDYES`
      ExecShell "open" "https://developer.microsoft.com/microsoft-edge/webview2/"
    ${EndIf}
  ${EndIf}
SectionEnd

Function un.onInit
  SetRegView 64
  StrCpy $Mode user
  SetShellVarContext current
  ReadRegStr $0 HKLM "${KEY}" "InstallLocation"
  ${If} $0 == $INSTDIR
    StrCpy $Mode all
    SetShellVarContext all
  ${EndIf}
FunctionEnd

Section Uninstall
  ${Do}
    nsExec::Exec '"$INSTDIR\${APP}" --is-running'
    Pop $0
    ${If} $0 != 0
      ${Break}
    ${EndIf}
    ${If} ${Silent}
      SetErrorLevel 3
      Abort
    ${EndIf}
    ${If} ${Cmd} `MessageBox MB_ICONEXCLAMATION|MB_RETRYCANCEL "$(Running)" IDCANCEL`
      Abort
    ${EndIf}
  ${Loop}
  ; the entries in the browsers belong to the user, so this comes before the administrator rights
  nsExec::Exec '"$INSTDIR\${APP}" --forget-browsers'
  Pop $0
  !insertmacro IsAdmin $0
  ${If} $Mode == all
  ${AndIf} $0 != Admin
    ClearErrors
    ExecShellWait "runas" "$INSTDIR\Uninstall.exe" "/S"
    ${If} ${Errors}
    ${OrIf} ${FileExists} "$INSTDIR\${APP}"
      SetErrorLevel 5
      Abort
    ${EndIf}
  ${Else}
    ; It can also run for another user. Windows does not open a running program for writing.
    ${If} ${FileExists} "$INSTDIR\${APP}"
      ClearErrors
      FileOpen $0 "$INSTDIR\${APP}" a
      ${If} ${Errors}
        SetErrorLevel 3
        MessageBox MB_ICONEXCLAMATION "$(Running)" /SD IDOK
        Abort
      ${EndIf}
      FileClose $0
    ${EndIf}
    Delete "$INSTDIR\omnivault-new\*.*"
    RMDir "$INSTDIR\omnivault-new"
    ; only files that belong to OmniVault, never the whole folder
    Delete "$INSTDIR\omnivault-app.exe*"
    Delete "$INSTDIR\omnivault-host.exe*"
    Delete "$INSTDIR\WebView2Loader.dll*"
    Delete "$INSTDIR\omnivault-update.json*"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"
    Delete "$SMPROGRAMS\OmniVault.lnk"
    ${If} $Mode == all
      DeleteRegKey HKLM "${KEY}"
    ${Else}
      DeleteRegKey HKCU "${KEY}"
    ${EndIf}
  ${EndIf}
SectionEnd
