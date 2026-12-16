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
  worktreeInactivityDays: 30,
};

function Harness() {
  const [draft, setDraft] = useState<Settings>(baseSettings);
  return (
    <>
      <SettingsGeneralCard draft={draft} setDraft={setDraft} />
      <output data-testid="retention-days">{String(draft.reportRetentionDays)}</output>
      <output data-testid="inactivity-days">{String(draft.worktreeInactivityDays)}</output>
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

  // Round 4 (#201): transient editing text must stay out of the
  // shared draft — another in-flight save reads the draft, and an
  // unnormalized value there (empty, fractional, over-range) is
  // rejected by the backend after the folder input was cleared.
  // The draft keeps the last normalized value until blur publishes.
  it('does not publish unnormalized editing text to the shared draft', () => {
    render(<Harness />);
    const input = screen.getByLabelText('Report and audit retention days') as HTMLInputElement;
    const draftValue = () => screen.getByTestId('retention-days').textContent;

    fireEvent.change(input, { target: { value: '' } });
    expect(draftValue()).toBe('30');
    fireEvent.change(input, { target: { value: '2.5' } });
    expect(input.value).toBe('2.5');
    expect(draftValue()).toBe('30');
    fireEvent.blur(input);
    // Blur publishes the normalized (truncated) value only.
    expect(draftValue()).toBe('2');

    fireEvent.change(input, { target: { value: '99999' } });
    expect(draftValue()).toBe('2');
    fireEvent.blur(input);
    expect(draftValue()).toBe('3650');

    fireEvent.change(input, { target: { value: '45' } });
    expect(draftValue()).toBe('3650');
    fireEvent.blur(input);
    expect(draftValue()).toBe('45');
  });
});

describe('SettingsGeneralCard worktree inactivity input', () => {
  it('keeps transient text local and publishes the normalized value on blur', () => {
    render(<Harness />);
    const input = screen.getByLabelText('Worktree inactivity days') as HTMLInputElement;
    const draftValue = () => screen.getByTestId('inactivity-days').textContent;
    expect(input.value).toBe('30');

    fireEvent.change(input, { target: { value: '' } });
    expect(input.value).toBe('');
    expect(draftValue()).toBe('30');
    fireEvent.change(input, { target: { value: '0' } });
    // Raw 0 stays local while editing; it never reaches the draft.
    expect(draftValue()).toBe('30');
    fireEvent.blur(input);
    // Blur clamps below-minimum to 1 — never an "always inactive" 0.
    expect(draftValue()).toBe('1');

    fireEvent.change(input, { target: { value: '99999' } });
    fireEvent.blur(input);
    expect(draftValue()).toBe('3650');
  });
});
