// URL sub-routes end to end: App hash round-trip and every page's initial tab coming from the hash.

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { App } from './App';
import { setEditorLoader } from './features/files/CodeEditor';
import FilesPage from './features/files/index';
import { fakeEditorModule, setupKit } from './features/files/testkit';
import { harness } from './features/network/harness.test-util';
import { setNetApi } from './features/network/api';
import NetworkPage from './features/network/index';
import { setOpsFetch } from './features/ops/api';
import Operations from './features/ops/index';
import { opsBackend } from './features/ops/testkit';
import { PolicyPage } from './features/policy/index';
import SettingsPage from './features/settings/index';
import { mockApi } from './features/workflow-editor/testing/mockApi';
import { WorkflowEditorPage } from './features/workflow-editor/WorkflowEditorPage';
import { backendOnline } from './state/data';
import { subRoute } from './state/route';
import { currentView } from './state/workspace';
import { resetAll } from './test/fakes';

const selected = (name: RegExp | string) => screen.getByRole('tab', { name }).getAttribute('aria-selected');
const hashChange = (h: string) => {
  location.hash = h;
  window.dispatchEvent(new HashChangeEvent('hashchange'));
};

afterEach(() => {
  cleanup();
  currentView.value = 'terminals';
});

describe('App hash round-trip', () => {
  beforeEach(() => {
    const be = resetAll();
    be.on('GET', '/adapters', () => ({ items: [] }));
    backendOnline.value = true;
    currentView.value = 'terminals';
  });

  it('loads #/settings/wireless with the Wireless tab and keeps the hash in sync', async () => {
    location.hash = '#/settings/wireless';
    render(<App />);
    expect(currentView.value).toBe('settings');
    expect(subRoute.value).toBe('wireless');
    await waitFor(() => expect(selected(/Wireless/)).toBe('true'));
    fireEvent.click(screen.getByRole('tab', { name: /Secrets vault/ }));
    expect(location.hash).toBe('#/settings/secrets');
    expect(selected(/Secrets vault/)).toBe('true');
    // hashchange to another sub-tab of the same view keeps the view and updates the tab
    hashChange('#/settings/general');
    await waitFor(() => expect(selected(/General/)).toBe('true'));
    // an unknown sub-tab falls back to the page default
    hashChange('#/settings/bogus');
    await waitFor(() => expect(selected(/Listeners/)).toBe('true'));
  });

  it('clears the sub-route when switching view', async () => {
    location.hash = '#/settings/wireless';
    render(<App />);
    await waitFor(() => expect(selected(/Wireless/)).toBe('true'));
    fireEvent.click(screen.getByText('Events', { selector: '.nav-item span' }));
    expect(currentView.value).toBe('events');
    expect(subRoute.value).toBe('');
    await waitFor(() => expect(location.hash).toBe('#/events'));
    fireEvent.click(screen.getByText('Settings', { selector: '.nav-item span' }));
    await waitFor(() => expect(selected(/Listeners/)).toBe('true')); // default tab
    await waitFor(() => expect(location.hash).toBe('#/settings'));
  });

  it('keeps the sub-route when the active view is clicked again', async () => {
    location.hash = '#/settings/wireless';
    render(<App />);
    await waitFor(() => expect(selected(/Wireless/)).toBe('true'));
    fireEvent.click(screen.getByText('Settings', { selector: '.nav-item span' }));
    expect(selected(/Wireless/)).toBe('true');
    expect(location.hash).toBe('#/settings/wireless');
  });

  it('canonicalizes the #/approvals alias to #/policy/approvals', async () => {
    location.hash = '#/approvals';
    render(<App />);
    expect(currentView.value).toBe('policy');
    await waitFor(() => expect(location.hash).toBe('#/policy/approvals'));
    await waitFor(() => expect(selected(/Approvals/)).toBe('true'));
    hashChange('#/captures');
    await waitFor(() => expect(location.hash).toBe('#/network/captures'));
    hashChange('#/network/captures/rings');
    await waitFor(() => expect(screen.getByRole('tab', { name: 'Pre-trigger rings' }).getAttribute('aria-selected')).toBe('true'));
  });

  it('terminals and unknown views are unaffected', async () => {
    location.hash = '#/nonsense/x';
    render(<App />);
    expect(currentView.value).toBe('terminals');
    await waitFor(() => expect(location.hash).toBe('#/terminals'));
  });
});

describe('pages take their initial tab from the hash', () => {
  it('settings', async () => {
    resetAll();
    subRoute.value = 'secrets';
    render(<SettingsPage />);
    expect(selected(/Secrets vault/)).toBe('true');
    fireEvent.click(screen.getByRole('tab', { name: /Serial-over-IP/ }));
    expect(subRoute.value).toBe('soip');
  });

  it('policy (and the initialTab prop is only a fallback)', async () => {
    resetAll();
    subRoute.value = 'timeline';
    render(<PolicyPage initialTab="risk" />);
    expect(selected(/Timeline/)).toBe('true');
    cleanup();
    subRoute.value = '';
    render(<PolicyPage initialTab="risk" />);
    expect(selected(/Risk rules/)).toBe('true');
  });

  it('ops, with localStorage only as fallback', async () => {
    opsBackend();
    try {
      localStorage.setItem('csd.ops.tab', 'storage');
      render(<Operations />);
      expect(selected(/Storage/)).toBe('true');
      cleanup();
      subRoute.value = 'plugins';
      render(<Operations />);
      expect(selected(/Plugins/)).toBe('true');
      fireEvent.click(screen.getByRole('tab', { name: /Updates/ }));
      expect(subRoute.value).toBe('updates');
    } finally {
      localStorage.removeItem('csd.ops.tab');
      setOpsFetch(null);
    }
  });

  it('network top tab and captures sub-tab', async () => {
    harness();
    try {
      localStorage.setItem('csd.network.tab', 'services');
      render(<NetworkPage />);
      expect(selected(/Services/)).toBe('true');
      cleanup();
      subRoute.value = 'captures/rings';
      render(<NetworkPage />);
      expect(document.getElementById('net-tab-captures')!.getAttribute('aria-selected')).toBe('true');
      expect(screen.getByRole('tab', { name: 'Pre-trigger rings' }).getAttribute('aria-selected')).toBe('true');
      fireEvent.click(screen.getByRole('tab', { name: 'Console → PCAP' }));
      expect(subRoute.value).toBe('captures/convert');
      fireEvent.click(screen.getByRole('tab', { name: /Tools/ }));
      expect(subRoute.value).toBe('tools');
    } finally {
      localStorage.removeItem('csd.network.tab');
      setNetApi(null);
    }
  });

  it('files', async () => {
    await setupKit();
    setEditorLoader(() => Promise.resolve(fakeEditorModule().module as never));
    subRoute.value = 'transfers';
    render(<FilesPage />);
    expect(selected(/Transfers/)).toBe('true');
    fireEvent.click(screen.getByRole('tab', { name: /Diff/ }));
    expect(subRoute.value).toBe('diff');
  });

  it('workflow editor: tab and selected item', async () => {
    const m = mockApi();
    subRoute.value = 'macros';
    render(<WorkflowEditorPage api={m.api} />);
    expect(selected(/Macros/)).toBe('true');
    fireEvent.click(screen.getByRole('tab', { name: /Schedules/ }));
    await waitFor(() => expect(subRoute.value).toBe('schedules'));
    cleanup();
    subRoute.value = 'workflows/fortigate-recover';
    render(<WorkflowEditorPage api={m.api} />);
    await screen.findByRole('button', { name: /Reboot \(reboot\)/ });
    expect(selected(/Workflows/)).toBe('true');
  });
});
