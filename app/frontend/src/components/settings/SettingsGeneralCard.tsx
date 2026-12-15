import type { Settings } from '../../api/client';
import type { Theme } from './useSettingsController';

export function SettingsGeneralCard(props: {
  draft: Settings;
  setDraft: (s: Settings) => void;
  theme?: Theme;
  onThemeChange?: (theme: Theme) => void;
  inputsDisabled?: boolean;
}) {
  const { draft, setDraft, theme, onThemeChange, inputsDisabled } = props;
  return (
    <section className="settings-group" aria-labelledby="general-settings-heading">
      <h2 id="general-settings-heading" className="settings-group-title">General</h2>
      <div className="settings-group-card">
        <div className="settings-list-row">
          <div className="settings-row-copy">
            <h3>Standard Temporary Files</h3>
            <p>Clean system and app temporary files that rebuild automatically.</p>
          </div>
          <div className="settings-row-control">
            <label className="checkbox tier-toggle">
              <input type="checkbox" aria-label="Enable Tier 1" checked={draft.enableTier1} onChange={(e) => setDraft({ ...draft, enableTier1: e.target.checked })} disabled={inputsDisabled} />
              <span className="tier-switch" aria-hidden="true" />
            </label>
          </div>
        </div>
        <div className="settings-list-row">
          <div className="settings-row-copy">
            <h3>Developer &amp; Package Caches</h3>
            <p>Clean package and build caches that can be downloaded or rebuilt again.</p>
          </div>
          <div className="settings-row-control">
            <label className="checkbox tier-toggle">
              <input type="checkbox" aria-label="Enable Tier 2" checked={draft.enableTier2} onChange={(e) => setDraft({ ...draft, enableTier2: e.target.checked })} disabled={inputsDisabled} />
              <span className="tier-switch" aria-hidden="true" />
            </label>
          </div>
        </div>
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
        <div className="settings-list-row">
          <div className="settings-row-copy">
            <h3><label htmlFor="report-retention-days">Report &amp; audit retention</label></h3>
            <p>Agent reports and local audit history older than this are purged automatically. Unresolved items are never purged.</p>
          </div>
          <div className="settings-row-control numeric-control">
            <input id="report-retention-days" className="compact-number" type="number" min={1} value={draft.reportRetentionDays ?? 30} onChange={(e) => setDraft({ ...draft, reportRetentionDays: Number(e.target.value || 30) })} disabled={inputsDisabled} aria-label="Report and audit retention days" />
            <span className="unit-suffix">days</span>
          </div>
        </div>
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
      </div>
    </section>
  );
}
