import { cleanup, render, screen } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { resetAll } from '../test/fakes';
import { clearFeatureCache, featureAvailable, featureLoader, featurePath, FeatureView, type FeatureLoaders } from './FeatureView';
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

  it('uses the real glob by default (no feature modules required)', () => {
    render(<FeatureView view={viewById('policy')!} />);
    expect(screen.getAllByText(/Policy/).length).toBeGreaterThan(0);
  });
});
