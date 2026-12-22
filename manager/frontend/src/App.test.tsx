import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { getStoredToken } from './lib/api';
import { mockFetch, renderApp, sampleStats, seedAuth, withMe } from './test/helpers';

describe('App routing and session lifecycle', () => {
  it('redirects unauthenticated visitors to the login page', async () => {
    mockFetch(() => undefined);
    renderApp('/agents');

    expect(await screen.findByRole('heading', { name: 'ورود به Sentinel' })).toBeInTheDocument();
  });

  it('drops a stored session when /auth/me rejects it', async () => {
    seedAuth('stale-token');
    mockFetch((request) => {
      if (request.url.pathname === '/api/v1/auth/me') {
        return { status: 401, body: { detail: 'توکن نامعتبر است' } };
      }
      return undefined;
    });
    renderApp('/');

    expect(await screen.findByRole('heading', { name: 'ورود به Sentinel' })).toBeInTheDocument();
    expect(getStoredToken()).toBeNull();
  });

  it('shows navigation, the current user and logs out', async () => {
    const user = userEvent.setup();
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/stats/overview') {
          return { body: sampleStats };
        }
        return undefined;
      }),
    );
    renderApp('/');

    expect(await screen.findByRole('heading', { name: 'داشبورد' })).toBeInTheDocument();
    expect(screen.getByText('admin')).toBeInTheDocument();
    expect(screen.getByText('مدیر')).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'ناوبری اصلی' });
    expect(within(nav).getByRole('link', { name: 'Agentها' })).toHaveAttribute('href', '/agents');
    expect(within(nav).getByRole('link', { name: 'رویدادها' })).toHaveAttribute('href', '/events');
    expect(within(nav).getByRole('link', { name: 'هشدارها' })).toHaveAttribute('href', '/alerts');
    expect(within(nav).getByRole('link', { name: 'قوانین' })).toHaveAttribute('href', '/rules');
    expect(within(nav).getByRole('link', { name: 'پاسخ' })).toHaveAttribute('href', '/response');
    expect(within(nav).getByRole('link', { name: 'پلی‌بوک‌ها' })).toHaveAttribute(
      'href',
      '/playbooks',
    );
    expect(within(nav).getByRole('link', { name: 'هوش تهدید' })).toHaveAttribute(
      'href',
      '/threat-intel',
    );
    expect(within(nav).getByRole('link', { name: 'YARA' })).toHaveAttribute('href', '/yara');
    expect(within(nav).getByRole('link', { name: 'انطباق' })).toHaveAttribute(
      'href',
      '/compliance',
    );
    expect(within(nav).getByRole('link', { name: 'MITRE ATT&CK' })).toHaveAttribute(
      'href',
      '/mitre',
    );
    expect(within(nav).getByRole('link', { name: 'کنترل دسترسی' })).toHaveAttribute(
      'href',
      '/access',
    );
    expect(within(nav).getByRole('link', { name: 'ممیزی' })).toHaveAttribute('href', '/audit');
    expect(within(nav).getByRole('link', { name: 'دستیار هوش مصنوعی' })).toHaveAttribute(
      'href',
      '/assistant',
    );

    await user.click(screen.getByRole('button', { name: 'خروج' }));
    expect(await screen.findByRole('heading', { name: 'ورود به Sentinel' })).toBeInTheDocument();
    expect(getStoredToken()).toBeNull();
  });

  it('logs the user out when an API call returns 401', async () => {
    const user = userEvent.setup();
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/stats/overview') {
          return { body: sampleStats };
        }
        if (request.url.pathname === '/api/v1/events') {
          return { status: 401, body: { detail: 'نشست منقضی شده است' } };
        }
        return undefined;
      }),
    );
    renderApp('/');

    await screen.findByRole('heading', { name: 'داشبورد' });
    const nav = screen.getByRole('navigation', { name: 'ناوبری اصلی' });
    await user.click(within(nav).getByRole('link', { name: 'رویدادها' }));

    expect(await screen.findByRole('heading', { name: 'ورود به Sentinel' })).toBeInTheDocument();
    expect(getStoredToken()).toBeNull();
  });

  it('shows the analyst role label and redirects unknown routes to the dashboard', async () => {
    const analyst = { id: 2, username: 'sara', role: 'analyst', is_active: true };
    seedAuth('tok', analyst);
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/stats/overview') {
          return { body: sampleStats };
        }
        return undefined;
      }, analyst),
    );
    renderApp('/does-not-exist');

    await waitFor(() =>
      expect(screen.getByRole('heading', { name: 'داشبورد' })).toBeInTheDocument(),
    );
    expect(screen.getByText('sara')).toBeInTheDocument();
    expect(screen.getByText('تحلیلگر')).toBeInTheDocument();
  });
});
