import {afterEach, expect, it, vi} from 'vitest';
import {loadWorkspace} from './api';

afterEach(() => { vi.unstubAllGlobals(); });

it('uses the authorized workspace id even when the display name overlaps', async () => {
  const fetch = vi.fn().mockResolvedValueOnce(Response.json({
    display_name: 'Alex', workspaces: [{id: 'north', role: 'analyst', name: 'Lab'}]
  })).mockResolvedValueOnce(Response.json([]));
  vi.stubGlobal('fetch', fetch);
  expect((await loadWorkspace()).datasets).toEqual([]);
  expect(fetch.mock.calls[1][0]).toBe('/api/v1/organizations/north/datasets');
});

it.each([401, 403, 503])('stops when membership lookup returns %s', async status => {
  const fetch = vi.fn().mockResolvedValue(new Response(null, {status}));
  vi.stubGlobal('fetch', fetch);
  await expect(loadWorkspace()).rejects.toThrow();
  expect(fetch).toHaveBeenCalledTimes(1);
});
