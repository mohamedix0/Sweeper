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
;
; The autostarted daemon keeps running from $INSTDIR, so its image is
; locked across upgrade/uninstall: stop the daemon installed in THIS
; directory before files are replaced or removed. `CheckIfAppIsRunning`
; is the template's existing per-path check (the same one guarding the
; main executable): it prompts the user and uses Restart Manager to
; close only processes locking the given file — no broader kill, and
; the daemon is per-user/non-elevated so the shutdown is permitted.
; A daemon stopped this way records its interrupted jobs on next
; startup (ADR 0012), exactly like any other abrupt exit. Deleting
; the scheduled task alone never stops a running program.

!macro NSIS_HOOK_PREINSTALL
  !insertmacro CheckIfAppIsRunning "$INSTDIR\sweeper-daemon.exe" "Sweeper daemon"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Registering Sweeper daemon autostart for the current user..."
  ExecWait `"$INSTDIR\sweeper-daemon.exe" --register-autostart` $0
  StrCmp $0 "0" sweeper_autostart_registered
    DetailPrint "Sweeper daemon autostart registration returned $0; the daemon can still be started manually."
  sweeper_autostart_registered:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro CheckIfAppIsRunning "$INSTDIR\sweeper-daemon.exe" "Sweeper daemon"
  DetailPrint "Removing Sweeper daemon autostart registration for the current user..."
  ExecWait `"$INSTDIR\sweeper-daemon.exe" --unregister-autostart` $0
  StrCmp $0 "0" sweeper_autostart_unregistered
    DetailPrint "Sweeper daemon autostart removal returned $0; any remaining per-user task can be removed with: sweeper-daemon --unregister-autostart"
  sweeper_autostart_unregistered:
!macroend
