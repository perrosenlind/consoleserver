import { cleanup, render, screen } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { resetAll } from '../test/fakes';
import { clearFeatureCache, featureAvailable, featureEntry, featureLoader, featurePath, FeatureView, LazySlot, SHELL_LOADERS, type FeatureLoaders } from './FeatureView';
import { viewById } from './registry';

beforeEach(() => {
  resetAll();
  clearFeatureCache();
});
afterEach(cleanup);

const files = viewById('files')!;

function Hello() {
  return <p>files feature mounted</p>;
}

describe('FeatureView', () => {
  it('resolves loader paths', () => {
    const loaders: FeatureLoaders = { [featurePath('files')]: async () => ({ default: Hello }) };
    expect(featurePath('ops')).toBe('../features/ops/index.tsx');
    expect(featureLoader('files', loaders)).toBeTypeOf('function');
    expect(featureLoader('ops', loaders)).toBeUndefined();
    expect(featureAvailable('files', loaders)).toBe(true);
    expect(featureAvailable('ops', loaders)).toBe(false);
    expect(featureAvailable(undefined, loaders)).toBe(false);
  });

  it('renders a placeholder when the feature module does not exist', () => {
    render(<FeatureView view={files} loaders={{}} />);
    expect(screen.getByText('Not available in this build yet')).toBeTruthy();
    expect(screen.getByText(/Firmware, configs/)).toBeTruthy();
  });

  it('lazy-loads the default export and caches it', async () => {
    let n = 0;
    const loaders: FeatureLoaders = {
      [featurePath('files')]: async () => {
        n++;
        return { default: Hello };
      },
    };
    render(<FeatureView view={files} loaders={loaders} />);
    expect(screen.getByText(/Loading Files/)).toBeTruthy();
    expect(await screen.findByText('files feature mounted')).toBeTruthy();
    cleanup();
    render(<FeatureView view={files} loaders={loaders} />);
    expect(screen.getByText('files feature mounted')).toBeTruthy();
    expect(n).toBe(1);
  });

  it('shows load errors and modules without a default export', async () => {
    render(<FeatureView view={files} loaders={{ [featurePath('files')]: () => Promise.reject(new Error('chunk failed')) }} />);
    expect(await screen.findByText(/Could not load Files: chunk failed/)).toBeTruthy();
    cleanup();
    render(<FeatureView view={files} loaders={{ [featurePath('files')]: async () => ({}) as never }} />);
    expect(await screen.findByText(/no default export/)).toBeTruthy();
  });

  it('passes props, and renders a fallback instead of the placeholder', async () => {
    const Tabbed = ({ initialTab }: { initialTab?: string }) => <p>tab={initialTab ?? 'none'}</p>;
    render(<FeatureView view={files} props={{ initialTab: 'approvals' }} loaders={{ [featurePath('files')]: async () => ({ default: Tabbed }) }} />);
    expect(await screen.findByText('tab=approvals')).toBeTruthy();
    cleanup();
    clearFeatureCache();
    render(<FeatureView view={files} loaders={{}} fallback={<p>built-in page</p>} />);
    expect(screen.getByText('built-in page')).toBeTruthy();
  });

  it('LazySlot renders a named export, and nothing when missing or broken', async () => {
    const Badge = ({ n }: { n: number }) => <span>badge {n}</span>;
    const loaders: FeatureLoaders = {
      'a.tsx': async () => ({ Badge }),
      'bad.tsx': () => Promise.reject(new Error('x')),
    };
    render(<LazySlot path="a.tsx" name="Badge" props={{ n: 3 }} loaders={loaders} />);
    expect(await screen.findByText('badge 3')).toBeTruthy();
    cleanup();
    const { container } = render(
      <>
        <LazySlot path="missing.tsx" name="Badge" loaders={loaders} />
        <LazySlot path="bad.tsx" name="Badge" loaders={loaders} />
        <LazySlot path="a.tsx" name="Nope" loaders={loaders} />
      </>,
    );
    await new Promise((r) => setTimeout(r, 0));
    expect(container.textContent).toBe('');
    // the shell globs point at real files
    expect(Object.keys(SHELL_LOADERS).sort()).toEqual(['../features/policy/ApprovalBadge.tsx', '../features/settings/pending.tsx']);
  });

  it('loads named page exports (workflow editor) from their own file', () => {
    expect(featureEntry('workflow-editor')).toEqual({ path: '../features/workflow-editor/WorkflowEditorPage.tsx', name: 'WorkflowEditorPage' });
    expect(featureEntry('files')).toEqual({ path: featurePath('files'), name: 'default' });
    expect(featureAvailable('workflow-editor')).toBe(true);
  });

  it('mounts the workflow editor for #/workflows and its Macros tab for #/macros', async () => {
    const Page = ({ initialTab }: { initialTab?: string }) => <p>wf tab={initialTab ?? 'workflows'}</p>;
    const loaders: FeatureLoaders = { [featureEntry('workflow-editor').path]: async () => ({ WorkflowEditorPage: Page }) };
    render(<FeatureView view={viewById('workflows')!} loaders={loaders} />);
    expect(await screen.findByText('wf tab=workflows')).toBeTruthy();
    cleanup();
    render(<FeatureView view={viewById('macros')!} props={{ initialTab: 'macros' }} loaders={loaders} />);
    expect(await screen.findByText('wf tab=macros')).toBeTruthy();
  });

  it('uses the real glob by default (no feature modules required)', () => {
    render(<FeatureView view={viewById('policy')!} />);
    expect(screen.getAllByText(/Policy/).length).toBeGreaterThan(0);
  });
});
