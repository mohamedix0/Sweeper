import type { ReactNode } from 'react';
import sweeperIcon from '../assets/sweeper-icon.png';
import { AnalyzerIcon, GitBranchIcon, LogsIcon, ScanIcon, SettingsIcon, ShieldIcon } from './Icons';

export type View = 'scan' | 'analyzer' | 'settings' | 'logs' | 'pairings' | 'worktrees';

type SwitchView = (next: View) => void;

function NavButton(props: { active: boolean; icon: ReactNode; label: string; onClick: () => void }) {
  return (
    <button aria-current={props.active ? 'page' : undefined} onClick={props.onClick}>
      {props.icon}
      <span>{props.label}</span>
    </button>
  );
}

function NavGroup(props: { label: string; children: ReactNode }) {
  return (
    <div className="nav-group">
      <div className="nav-group-label">{props.label}</div>
      {props.children}
    </div>
  );
}

function WorkspaceLinks(props: { view: View; onSwitchView: SwitchView }) {
  return (
    <NavGroup label="Workspace">
      <NavButton
        active={props.view === 'scan'}
        icon={<ScanIcon className="nav-icon" />}
        label="Scan & Clean"
        onClick={() => props.onSwitchView('scan')}
      />
      <NavButton
        active={props.view === 'analyzer'}
        icon={<AnalyzerIcon className="nav-icon" />}
        label="Analyzer"
        onClick={() => props.onSwitchView('analyzer')}
      />
      <NavButton
        active={props.view === 'worktrees'}
        icon={<GitBranchIcon className="nav-icon" />}
        label="Git Worktrees"
        onClick={() => props.onSwitchView('worktrees')}
      />
    </NavGroup>
  );
}

function SystemLinks(props: { view: View; onSwitchView: SwitchView }) {
  return (
    <NavGroup label="System">
      <NavButton
        active={props.view === 'settings'}
        icon={<SettingsIcon className="nav-icon" />}
        label="Settings"
        onClick={() => props.onSwitchView('settings')}
      />
      <NavButton
        active={props.view === 'logs'}
        icon={<LogsIcon className="nav-icon" />}
        label="Activity"
        onClick={() => props.onSwitchView('logs')}
      />
      <NavButton
        active={props.view === 'pairings'}
        icon={<ShieldIcon className="nav-icon" />}
        label="Agent Pairings"
        onClick={() => props.onSwitchView('pairings')}
      />
    </NavGroup>
  );
}

function PrivilegeControl(props: {
  elevationAria: string;
  isElevated: boolean;
  relaunching: boolean;
  onRunAsAdministrator: () => void;
}) {
  if (props.isElevated) {
    return (
      <div className="sidebar-privilege-control elevated" aria-label={props.elevationAria} title={`${props.elevationAria} · Running with administrator privileges`}>
        <ShieldIcon className="privilege-icon" /><span>Administrator</span>
      </div>
    );
  }
  return (
    <>
      <span className="sr-only" aria-label={props.elevationAria}>{props.elevationAria}</span>
      <button type="button" className="sidebar-privilege-control" onClick={props.onRunAsAdministrator} disabled={props.relaunching} aria-label={props.relaunching ? 'Standard Mode · Requesting elevation' : 'Standard Mode · Elevate'} title="Restarts Sweeper as Administrator (preserves settings)">
        <ShieldIcon className="privilege-icon" />
        <span>{props.relaunching ? 'Requesting…' : 'Standard Mode · Elevate'}</span>
      </button>
    </>
  );
}

export function AppSidebar(props: {
  view: View;
  onSwitchView: (next: View) => void;
  elevationAria: string;
  isElevated: boolean;
  relaunching: boolean;
  onRunAsAdministrator: () => void;
}) {
  return (
    <aside className="sidebar" aria-label="Sidebar">
      <div className="sidebar-top">
        <div className="brand">
          <img className="brand-icon" src={sweeperIcon} alt="" width={24} height={24} />
          <span className="brand-text">Sweeper</span>
        </div>
        <nav className="nav" aria-label="Primary">
          <WorkspaceLinks view={props.view} onSwitchView={props.onSwitchView} />
          <SystemLinks view={props.view} onSwitchView={props.onSwitchView} />
        </nav>
      </div>
      <div className="sidebar-footer">
        <div className="sidebar-priv-block sidebar-priv-compact">
          <PrivilegeControl
            elevationAria={props.elevationAria}
            isElevated={props.isElevated}
            relaunching={props.relaunching}
            onRunAsAdministrator={props.onRunAsAdministrator}
          />
        </div>
      </div>
    </aside>
  );
}
