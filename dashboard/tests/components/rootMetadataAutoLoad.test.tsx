import { useState } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import { HttpResponse } from 'msw';
import { server } from '../msw';
import { renderWithProviders } from '../render';
import { callsTo, route, useFakeApi } from '../fakeApi';
import { RenewRoot } from '@/components/settings/tuf/RenewRoot';
import { RotateRootKeys } from '@/components/settings/tuf/RotateRootKeys';
import { RotateRoleKeys } from '@/components/settings/tuf/RotateRoleKeys';

const root = {
  signed: { version: 5, expires: '2027-01-01T00:00:00Z', keys: { a: {} }, roles: { root: { keyids: ['a'], threshold: 1 } } },
  signatures: [],
};

const props = { isBootstrapSuccess: true, onSaveToHistory: vi.fn(), onCheckTufTasks: vi.fn(), onUpdateMetadata: vi.fn() };

const requestedApps = () => callsTo('GET', '/tuf/v1/metadata/root').map((call) => call.query.get('appName'));

// A repeated request starts within milliseconds of the failed one, so a short pause is enough to see it.
const expectRequests = async (apps: string[]) => {
  await waitFor(() => expect(requestedApps().length).toBeGreaterThanOrEqual(apps.length));
  await new Promise((resolve) => setTimeout(resolve, 200));
  expect(requestedApps()).toEqual(apps);
};

beforeEach(() => {
  useFakeApi();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe.each([
  ['RenewRoot', RenewRoot, 'Renew root'],
  ['RotateRootKeys', RotateRootKeys, 'Rotate root keys'],
  ['RotateRoleKeys', RotateRoleKeys, 'Rotate top-level role keys'],
])('%s root metadata auto-load', (_, Component, title) => {
  const open = async () => {
    const Page = () => {
      const [app, setApp] = useState('beta');
      return (
        <>
          <button onClick={() => setApp('gamma')}>Select gamma</button>
          <Component {...props} selectedApp={app} />
        </>
      );
    };
    const { user } = renderWithProviders(<Page />);
    const toggle = () => user.click(screen.getByRole('heading', { name: title }));
    await toggle();
    return { user, toggle };
  };

  it.each([
    ['a failed request', () => HttpResponse.json({ error: 'root unavailable' }, { status: 500 })],
    ['an answer without trusted_root', () => HttpResponse.json({ data: {} })],
  ])('sends one request after %s', async (_case, answer) => {
    server.use(route('get', '/tuf/v1/metadata/root', answer));
    await open();
    await expectRequests(['beta']);
  });

  it('tries again by hand, after reopening and for another app', async () => {
    server.use(route('get', '/tuf/v1/metadata/root', () => HttpResponse.json({ data: {} })));
    const { user, toggle } = await open();
    await expectRequests(['beta']);

    await user.click(screen.getAllByRole('button', { name: /Get current root/ })[0]);
    await expectRequests(['beta', 'beta']);

    await toggle();
    await toggle();
    await expectRequests(['beta', 'beta', 'beta']);

    await user.click(screen.getByRole('button', { name: 'Select gamma' }));
    await expectRequests(['beta', 'beta', 'beta', 'gamma']);
  });

  it('loads the app selected while the previous one was loading', async () => {
    let answerBeta = () => {};
    const betaAnswered = new Promise<void>((resolve) => {
      answerBeta = resolve;
    });
    server.use(
      route('get', '/tuf/v1/metadata/root', async ({ request }) => {
        if (new URL(request.url).searchParams.get('appName') === 'beta') await betaAnswered;
        return HttpResponse.json({ data: { trusted_root: root } });
      }),
    );
    const { user } = await open();
    await waitFor(() => expect(requestedApps()).toEqual(['beta']));
    await user.click(screen.getByRole('button', { name: 'Select gamma' }));
    answerBeta();
    await expectRequests(['beta', 'gamma']);
  });
});
