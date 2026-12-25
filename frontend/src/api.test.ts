import { afterEach, expect, it, vi } from 'vitest';
import { AccessError, decision, loadWorkspace, review, type Review } from './api';

afterEach(() => {
  vi.unstubAllGlobals();
});

it('uses the authorized workspace id even when the display name overlaps', async () => {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json({
        display_name: 'Alex',
        workspaces: [{ id: 'north', role: 'analyst', name: 'Lab' }],
      }),
    )
    .mockResolvedValueOnce(Response.json([]));
  vi.stubGlobal('fetch', fetch);
  expect((await loadWorkspace()).datasets).toEqual([]);
  expect(fetch.mock.calls[1][0]).toBe('/api/v1/organizations/north/datasets');
});

it.each([401, 403, 503])('stops when membership lookup returns %s', async (status) => {
  const fetch = vi.fn().mockResolvedValue(new Response(null, { status }));
  vi.stubGlobal('fetch', fetch);
  await expect(loadWorkspace()).rejects.toThrow();
  expect(fetch).toHaveBeenCalledTimes(1);
});

it('rejects an incompatible page version instead of rendering stale data', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn().mockResolvedValue(Response.json({ schema_version: 'review-v2', items: [] })),
  );
  await expect(review('cases', new AbortController().signal, 'lab')).rejects.toThrow(
    /Incompatible/,
  );
});

it('pins both requests to one decision and rejects a response from a different case', async () => {
  const item = { case_id: 'case', analysis_id: 'first', dataset_id: 'lab' } as Review;
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ ...item, schema_version: 'review-v1' }))
    .mockResolvedValueOnce(
      Response.json({ ...item, case_id: 'other', schema_version: 'review-v1' }),
    );
  vi.stubGlobal('fetch', fetch);
  const signal = new AbortController().signal;
  await expect(decision(item, signal, 'tenant')).rejects.toBeInstanceOf(AccessError);
  for (const [url, options] of fetch.mock.calls) {
    expect(url).toContain('analysis_id=first');
    expect(options.signal).toBe(signal);
    expect(options.headers['X-Workspace']).toBe('tenant');
    expect(options.cache).toBe('no-store');
  }
});

it('distinguishes a request budget from an invalid login', async () => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 429 })));
  await expect(review('cases', new AbortController().signal, 'lab')).rejects.toThrow(/limit/);
});
