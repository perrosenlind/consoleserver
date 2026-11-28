// Per-test reset of URL sub-route state (it is module-global, like the hash).
import { afterEach } from 'vitest';
import { subRoute } from '../state/route';

afterEach(() => {
  subRoute.value = '';
  if (typeof location !== 'undefined' && location.hash) history.replaceState(null, '', location.pathname);
});
