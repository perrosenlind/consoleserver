// Global per-test hygiene for vitest (registered via setupFiles in vite.config.ts).
import { act } from 'preact/test-utils';
import { afterEach } from 'vitest';
import { subRoute } from '../state/route';

afterEach(async () => {
  // Flush effects Preact scheduled after paint (rAF / setTimeout) while jsdom is
  // still alive. Otherwise a pending effect cleanup (e.g. a removeEventListener
  // on window) can fire after the environment is torn down and fail the run
  // with "window is not defined" even though every test passed (seen in CI).
  await act(async () => {});
  // Reset URL sub-route state (it is module-global, like the hash).
  subRoute.value = '';
  if (typeof location !== 'undefined' && location.hash) history.replaceState(null, '', location.pathname);
});
