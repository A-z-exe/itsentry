import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { mockFetch, renderApp, sampleStats, seedAuth, testUser, withMe } from '../test/helpers';

describe('LoginPage', () => {
  it('validates empty fields before calling the API', async () => {
    const user = userEvent.setup();
    const fetchMock = mockFetch(() => undefined);
    renderApp('/login');

    expect(screen.getByRole('heading', { name: 'ورود به Sentinel' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'ورود' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'نام کاربری و رمز عبور را وارد کنید',
    );
    expect(fetchMock.fn).not.toHaveBeenCalled();
  });

  it('shows the server error message when credentials are rejected', async () => {
    const user = userEvent.setup();
    mockFetch((request) => {
      if (request.url.pathname === '/api/v1/auth/login') {
        return { status: 401, body: { detail: 'نام کاربری یا رمز عبور نادرست است' } };
      }
      return undefined;
    });
    renderApp('/login');

    await user.type(screen.getByLabelText('نام کاربری'), 'admin');
    await user.type(screen.getByLabelText('رمز عبور'), 'wrong');
    await user.click(screen.getByRole('button', { name: 'ورود' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('نام کاربری یا رمز عبور نادرست است');
  });

  it('logs in, stores the session and navigates to the dashboard', async () => {
    const user = userEvent.setup();
    const fetchMock = mockFetch((request) => {
      if (request.url.pathname === '/api/v1/auth/login') {
        return {
          body: {
            access_token: 'issued-token',
            token_type: 'bearer',
            expires_in: 3600,
            user: testUser,
          },
        };
      }
      if (request.url.pathname === '/api/v1/stats/overview') {
        return { body: sampleStats };
      }
      return undefined;
    });
    renderApp('/login');

    await user.type(screen.getByLabelText('نام کاربری'), ' admin ');
    await user.type(screen.getByLabelText('رمز عبور'), 'secret');
    await user.click(screen.getByRole('button', { name: 'ورود' }));

    expect(await screen.findByRole('heading', { name: 'داشبورد' })).toBeInTheDocument();
    expect(window.localStorage.getItem('sentinel_token')).toBe('issued-token');
    expect(window.localStorage.getItem('sentinel_user')).toContain('admin');
    expect(fetchMock.calls[0].body).toEqual({ username: 'admin', password: 'secret' });
    expect(fetchMock.calls[1].headers.get('Authorization')).toBe('Bearer issued-token');
  });

  it('redirects an already authenticated user away from the login page', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/stats/overview') {
          return { body: sampleStats };
        }
        return undefined;
      }),
    );
    renderApp('/login');

    await waitFor(() =>
      expect(screen.getByRole('heading', { name: 'داشبورد' })).toBeInTheDocument(),
    );
  });
});
