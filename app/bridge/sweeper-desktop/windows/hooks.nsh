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
;
; Upgrade restart (#201 round 4): stopping the daemon for the upgrade
; must not leave it down until the next logon. PREINSTALL therefore
; probes Restart Manager for a running daemon from THIS directory
; (the same signal `CheckIfAppIsRunning` uses: RmGetList reporting
; ERROR_MORE_DATA means a process locks the file) and records the
; result in $SweeperDaemonWasRunning. POSTINSTALL, after the
; registration step succeeds, starts the daemon again only when that
; probe saw it running — a fresh install (nothing was running) keeps
; the logon-only behavior, and the uninstall path never restarts.
; The probe is read-only (RmGetList without RmShutdown); the only
; stop mechanism remains the template's existing Restart Manager
; prompt in `CheckIfAppIsRunning`.

Var SweeperDaemonWasRunning

!macro NSIS_HOOK_PREINSTALL
  StrCpy $SweeperDaemonWasRunning "0"
  !insertmacro RestartManager_StartSession $R0
  ${If} $R0 != ""
    !insertmacro RestartManager_RegisterFile $R0 "$INSTDIR\sweeper-daemon.exe"
    ${If} $0 = 0
      System::Call 'RSTRTMGR::RmGetList(p R0, *i .r1, *i .r2, p 0, *i .r3) i .r0'
      ${If} $0 = ${ERROR_MORE_DATA}
        StrCpy $SweeperDaemonWasRunning "1"
      ${EndIf}
    ${EndIf}
    !insertmacro RestartManager_EndSession $R0
  ${EndIf}
  !insertmacro CheckIfAppIsRunning "$INSTDIR\sweeper-daemon.exe" "Sweeper daemon"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Registering Sweeper daemon autostart for the current user..."
  ExecWait `"$INSTDIR\sweeper-daemon.exe" --register-autostart` $0
  StrCmp $0 "0" sweeper_autostart_registered
    DetailPrint "Sweeper daemon autostart registration returned $0; the daemon can still be started manually."
    Goto sweeper_autostart_done
  sweeper_autostart_registered:
  StrCmp $SweeperDaemonWasRunning "1" sweeper_daemon_restart
    Goto sweeper_autostart_done
  sweeper_daemon_restart:
    DetailPrint "Restarting Sweeper daemon stopped for this upgrade..."
    Exec `"$INSTDIR\sweeper-daemon.exe"`
  sweeper_autostart_done:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro CheckIfAppIsRunning "$INSTDIR\sweeper-daemon.exe" "Sweeper daemon"
  DetailPrint "Removing Sweeper daemon autostart registration for the current user..."
  ExecWait `"$INSTDIR\sweeper-daemon.exe" --unregister-autostart` $0
  StrCmp $0 "0" sweeper_autostart_unregistered
    DetailPrint "Sweeper daemon autostart removal returned $0; any remaining per-user task can be removed with: sweeper-daemon --unregister-autostart"
  sweeper_autostart_unregistered:
!macroend
