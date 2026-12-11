import sweeperIcon from '../assets/sweeper-icon.png';
import { AnalyzerIcon, GitBranchIcon, LogsIcon, ScanIcon, SettingsIcon, ShieldIcon } from './Icons';

export type View = 'scan' | 'analyzer' | 'settings' | 'logs' | 'pairings' | 'worktrees';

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
          <div className="nav-group">
            <div className="nav-group-label">Workspace</div>
            <button aria-current={props.view === 'scan' ? 'page' : undefined} onClick={() => props.onSwitchView('scan')}>
              <ScanIcon className="nav-icon" /><span>Scan &amp; Clean</span>
            </button>
            <button aria-current={props.view === 'analyzer' ? 'page' : undefined} onClick={() => props.onSwitchView('analyzer')}>
              <AnalyzerIcon className="nav-icon" /><span>Analyzer</span>
            </button>
            <button aria-current={props.view === 'worktrees' ? 'page' : undefined} onClick={() => props.onSwitchView('worktrees')}>
              <GitBranchIcon className="nav-icon" /><span>Git Worktrees</span>
            </button>
          </div>
          <div className="nav-group">
            <div className="nav-group-label">System</div>
            <button aria-current={props.view === 'settings' ? 'page' : undefined} onClick={() => props.onSwitchView('settings')}>
              <SettingsIcon className="nav-icon" /><span>Settings</span>
            </button>
            <button aria-current={props.view === 'logs' ? 'page' : undefined} onClick={() => props.onSwitchView('logs')}>
              <LogsIcon className="nav-icon" /><span>Activity</span>
            </button>
            <button aria-current={props.view === 'pairings' ? 'page' : undefined} onClick={() => props.onSwitchView('pairings')}>
              <ShieldIcon className="nav-icon" /><span>Agent Pairings</span>
            </button>
          </div>
        </nav>
      </div>
      <div className="sidebar-footer">
        {!props.isElevated ? (
          <div className="sidebar-priv-block sidebar-priv-compact">
            <span className="sr-only" aria-label={props.elevationAria}>{props.elevationAria}</span>
            <button type="button" className="sidebar-privilege-control" onClick={props.onRunAsAdministrator} disabled={props.relaunching} aria-label={props.relaunching ? 'Standard Mode · Requesting elevation' : 'Standard Mode · Elevate'} title="Restarts Sweeper as Administrator (preserves settings)">
              <ShieldIcon className="privilege-icon" />
              <span>{props.relaunching ? 'Requesting…' : 'Standard Mode · Elevate'}</span>
            </button>
          </div>
        ) : (
          <div className="sidebar-priv-block sidebar-priv-compact">
            <div className="sidebar-privilege-control elevated" aria-label={props.elevationAria} title={`${props.elevationAria} · Running with administrator privileges`}>
              <ShieldIcon className="privilege-icon" /><span>Administrator</span>
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
