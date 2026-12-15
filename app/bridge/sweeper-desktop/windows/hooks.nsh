; Sweeper NSIS installer hooks (#201): per-user daemon autostart.
;
; The daemon registers its ONLOGON task for the CURRENT USER only after
; files are copied, and removes exactly that registration before
; uninstall deletes anything. Registration/removal itself is done by the
; daemon binary (`sweeper-daemon.exe --register-autostart` /
; `--unregister-autostart`), which identity-validates the existing task
; before writing: a same-named task pointing at a different executable
; is refused and left untouched. No elevation, no machine-wide hive,
; no foreign tasks are ever modified.

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Registering Sweeper daemon autostart for the current user..."
  ExecWait `"$INSTDIR\sweeper-daemon.exe" --register-autostart` $0
  StrCmp $0 "0" sweeper_autostart_registered
    DetailPrint "Sweeper daemon autostart registration returned $0; the daemon can still be started manually."
  sweeper_autostart_registered:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Removing Sweeper daemon autostart registration for the current user..."
  ExecWait `"$INSTDIR\sweeper-daemon.exe" --unregister-autostart` $0
  StrCmp $0 "0" sweeper_autostart_unregistered
    DetailPrint "Sweeper daemon autostart removal returned $0; any remaining per-user task can be removed with: sweeper-daemon --unregister-autostart"
  sweeper_autostart_unregistered:
!macroend
