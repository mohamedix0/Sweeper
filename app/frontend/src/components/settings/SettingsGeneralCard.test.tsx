import { fireEvent, render, screen } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import type { Settings } from '../../api/client';
import { SettingsGeneralCard } from './SettingsGeneralCard';

const baseSettings: Settings = {
  enableTier1: true,
  enableTier2: true,
  enableTier3: false,
  enableElevationTargets: false,
  minAgeHours: 24,
  allowDeleteUnknown: false,
  customPaths: [],
  staleProjectDays: 30,
  reportRetentionDays: 30,
};

function Harness() {
  const [draft, setDraft] = useState<Settings>(baseSettings);
  return (
    <>
      <SettingsGeneralCard draft={draft} setDraft={setDraft} />
      <output data-testid="retention-days">{String(draft.reportRetentionDays)}</output>
    </>
  );
}

describe('SettingsGeneralCard retention input', () => {
  it('allows an empty value while editing, then applies the default on blur', () => {
    render(<Harness />);
    const input = screen.getByLabelText('Report and audit retention days') as HTMLInputElement;
    expect(input.value).toBe('30');
    fireEvent.change(input, { target: { value: '' } });
    // Empty while editing: not immediately rewritten to 30.
    expect(input.value).toBe('');
    fireEvent.blur(input);
    expect(input.value).toBe('30');
    expect(screen.getByTestId('retention-days').textContent).toBe('30');
  });

  it('accepts a clear-then-type replacement and clamps bounds on blur', () => {
    render(<Harness />);
    const input = screen.getByLabelText('Report and audit retention days') as HTMLInputElement;
    fireEvent.change(input, { target: { value: '' } });
    fireEvent.change(input, { target: { value: '45' } });
    expect(input.value).toBe('45');
    fireEvent.blur(input);
    expect(screen.getByTestId('retention-days').textContent).toBe('45');

    fireEvent.change(input, { target: { value: '99999' } });
    fireEvent.blur(input);
    expect(screen.getByTestId('retention-days').textContent).toBe('3650');
  });
});
