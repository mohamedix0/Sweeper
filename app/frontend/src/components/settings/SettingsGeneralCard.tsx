import { useState } from 'react';
import type { Settings } from '../../api/client';
import type { Theme } from './useSettingsController';

type SettingsGeneralCardProps = {
  draft: Settings;
  setDraft: (s: Settings) => void;
  theme?: Theme;
  onThemeChange?: (theme: Theme) => void;
  inputsDisabled?: boolean;
};

function TierToggleRow(props: {
  title: string;
  description: string;
  ariaLabel: string;
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  inputsDisabled?: boolean;
}) {
  const { title, description, ariaLabel, checked, onCheckedChange, inputsDisabled } = props;
  return (
    <div className="settings-list-row">
      <div className="settings-row-copy">
        <h3>{title}</h3>
        <p>{description}</p>
      </div>
      <div className="settings-row-control">
        <label className="checkbox tier-toggle">
          <input type="checkbox" aria-label={ariaLabel} checked={checked} onChange={(e) => onCheckedChange(e.target.checked)} disabled={inputsDisabled} />
          <span className="tier-switch" aria-hidden="true" />
        </label>
      </div>
    </div>
  );
}

function MinimumAgeRow(props: { draft: Settings; setDraft: (s: Settings) => void; inputsDisabled?: boolean }) {
  const { draft, setDraft, inputsDisabled } = props;
  return (
    <div className="settings-list-row">
      <div className="settings-row-copy">
        <h3><label htmlFor="min-age-hours">Minimum file age</label></h3>
        <p>Skip files changed more recently than this.</p>
        {draft.minAgeHours < 24 && <span className="inline-warn-text" role="note">Warning: below 24 hours may include very recent files.</span>}
      </div>
      <div className="settings-row-control numeric-control">
        <input id="min-age-hours" className="compact-number" type="number" min={0} value={draft.minAgeHours} onChange={(e) => setDraft({ ...draft, minAgeHours: Number(e.target.value || 0) })} disabled={inputsDisabled} />
        <span className="unit-suffix">hours</span>
      </div>
    </div>
  );
}

function RetentionDaysRow(props: { draft: Settings; setDraft: (s: Settings) => void; inputsDisabled?: boolean }) {
  const { draft, setDraft, inputsDisabled } = props;
  // Transient editing text: clearing the field to type a replacement
  // must stay empty while editing; the default (30) and the 1–3650
  // bounds are applied on blur, not forced into the input mid-edit.
  const [editing, setEditing] = useState<string | null>(null);
  const value = editing ?? String(draft.reportRetentionDays ?? 30);
  // Raw editing text stays component-local: the shared draft only
  // ever receives the normalized value published on blur (truncated
  // to the 1–3650 range, or the 30 default). Streaming transient
  // text (empty, `2.5`, over-range) into the draft would let another
  // in-flight save submit an unnormalized retention the backend
  // rejects before validation runs.
  const onChange = (raw: string) => {
    setEditing(raw);
  };
  const onBlur = () => {
    if (editing === null) return;
    const parsed = Number(editing);
    const committed =
      editing.trim() !== '' && Number.isFinite(parsed)
        ? Math.min(3650, Math.max(1, Math.trunc(parsed)))
        : 30;
    setDraft({ ...draft, reportRetentionDays: committed });
    setEditing(null);
  };
  return (
    <div className="settings-list-row">
      <div className="settings-row-copy">
        <h3><label htmlFor="report-retention-days">Report &amp; audit retention</label></h3>
        <p>Agent reports and local audit history older than this are purged automatically. Unresolved items are never purged.</p>
      </div>
      <div className="settings-row-control numeric-control">
        <input id="report-retention-days" className="compact-number" type="number" min={1} max={3650} value={value} onChange={(e) => onChange(e.target.value)} onBlur={onBlur} disabled={inputsDisabled} aria-label="Report and audit retention days" />
        <span className="unit-suffix">days</span>
      </div>
    </div>
  );
}

function WorktreeInactivityDaysRow(props: { draft: Settings; setDraft: (s: Settings) => void; inputsDisabled?: boolean }) {
  const { draft, setDraft, inputsDisabled } = props;
  // Same transient-edit pattern as RetentionDaysRow (#215): raw text
  // stays component-local; the shared draft only ever receives the
  // normalized value published on blur (truncated to the 1–3650
  // range, or the 30 default). There is no 0/"disabled" value:
  // inactivity is a safety proof, so a below-minimum entry can
  // never make a worktree read as proven inactive.
  const [editing, setEditing] = useState<string | null>(null);
  const value = editing ?? String(draft.worktreeInactivityDays ?? 30);
  const onChange = (raw: string) => {
    setEditing(raw);
  };
  const onBlur = () => {
    if (editing === null) return;
    const parsed = Number(editing);
    const committed =
      editing.trim() !== '' && Number.isFinite(parsed)
        ? Math.min(3650, Math.max(1, Math.trunc(parsed)))
        : 30;
    setDraft({ ...draft, worktreeInactivityDays: committed });
    setEditing(null);
  };
  return (
    <div className="settings-list-row">
      <div className="settings-row-copy">
        <h3><label htmlFor="worktree-inactivity-days">Worktree inactivity</label></h3>
        <p>Merged Git worktrees inactive at least this long (and pushed) may clean automatically. Recent or unproven worktrees always ask first.</p>
      </div>
      <div className="settings-row-control numeric-control">
        <input id="worktree-inactivity-days" className="compact-number" type="number" min={1} max={3650} value={value} onChange={(e) => onChange(e.target.value)} onBlur={onBlur} disabled={inputsDisabled} aria-label="Worktree inactivity days" />
        <span className="unit-suffix">days</span>
      </div>
    </div>
  );
}

function AppearanceRow(props: {
  theme?: Theme;
  onThemeChange?: (theme: Theme) => void;
  inputsDisabled?: boolean;
}) {
  const { theme, onThemeChange, inputsDisabled } = props;
  return (
    <div className="settings-list-row">
      <div className="settings-row-copy">
        <h3>Appearance</h3>
        <p>Choose how Sweeper looks on this device.</p>
      </div>
      <div className="settings-row-control">
        <div className="theme-toggle" role="group" aria-label="Appearance">
          <button type="button" className={theme === 'dark' ? 'theme-segment active' : 'theme-segment'} aria-pressed={theme === 'dark'} onClick={() => onThemeChange?.('dark')} disabled={!onThemeChange || inputsDisabled}>Dark</button>
          <button type="button" className={theme === 'light' ? 'theme-segment active' : 'theme-segment'} aria-pressed={theme === 'light'} onClick={() => onThemeChange?.('light')} disabled={!onThemeChange || inputsDisabled}>Light</button>
        </div>
      </div>
    </div>
  );
}

export function SettingsGeneralCard(props: SettingsGeneralCardProps) {
  const { draft, setDraft, theme, onThemeChange, inputsDisabled } = props;
  return (
    <section className="settings-group" aria-labelledby="general-settings-heading">
      <h2 id="general-settings-heading" className="settings-group-title">General</h2>
      <div className="settings-group-card">
        <TierToggleRow
          title="Standard Temporary Files"
          description="Clean system and app temporary files that rebuild automatically."
          ariaLabel="Enable Tier 1"
          checked={draft.enableTier1}
          onCheckedChange={(checked) => setDraft({ ...draft, enableTier1: checked })}
          inputsDisabled={inputsDisabled}
        />
        <TierToggleRow
          title="Developer & Package Caches"
          description="Clean package and build caches that can be downloaded or rebuilt again."
          ariaLabel="Enable Tier 2"
          checked={draft.enableTier2}
          onCheckedChange={(checked) => setDraft({ ...draft, enableTier2: checked })}
          inputsDisabled={inputsDisabled}
        />
        <MinimumAgeRow draft={draft} setDraft={setDraft} inputsDisabled={inputsDisabled} />
        <RetentionDaysRow draft={draft} setDraft={setDraft} inputsDisabled={inputsDisabled} />
        <WorktreeInactivityDaysRow draft={draft} setDraft={setDraft} inputsDisabled={inputsDisabled} />
        <AppearanceRow theme={theme} onThemeChange={onThemeChange} inputsDisabled={inputsDisabled} />
      </div>
    </section>
  );
}
