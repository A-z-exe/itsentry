import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { ROLE_LABELS } from '../lib/response';

const NAV_ITEMS = [
  { to: '/', label: 'داشبورد', end: true },
  { to: '/agents', label: 'Agentها', end: false },
  { to: '/events', label: 'رویدادها', end: false },
  { to: '/alerts', label: 'هشدارها', end: false },
  { to: '/rules', label: 'قوانین', end: false },
  { to: '/response', label: 'پاسخ', end: false },
  { to: '/playbooks', label: 'پلی‌بوک‌ها', end: false },
  { to: '/threat-intel', label: 'هوش تهدید', end: false },
  { to: '/yara', label: 'YARA', end: false },
  { to: '/compliance', label: 'انطباق', end: false },
  { to: '/mitre', label: 'MITRE ATT&CK', end: false },
  { to: '/access', label: 'کنترل دسترسی', end: false },
  { to: '/audit', label: 'ممیزی', end: false },
  { to: '/assistant', label: 'دستیار هوش مصنوعی', end: false },
];

function ShieldIcon() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      className="h-7 w-7 text-blue-400"
    >
      <path d="M12 3l7 3v5c0 4.5-2.9 8.3-7 10-4.1-1.7-7-5.5-7-10V6l7-3z" />
      <path d="M9 12l2 2 4-4" />
    </svg>
  );
}

export function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/login', { replace: true });
  };

  return (
    <div className="min-h-screen bg-[radial-gradient(ellipse_at_top,_rgba(37,99,235,0.16),_transparent_55%)]">
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/85 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <ShieldIcon />
            <div className="leading-tight">
              <div className="text-base font-bold tracking-tight text-white">Sentinel</div>
              <div className="text-[11px] text-slate-400">مرکز عملیات امنیت</div>
            </div>
          </div>

          <nav aria-label="ناوبری اصلی" className="flex flex-wrap items-center gap-1">
            {NAV_ITEMS.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  `rounded-lg px-3 py-1.5 text-sm transition ${
                    isActive
                      ? 'bg-blue-600/20 font-medium text-blue-200 ring-1 ring-inset ring-blue-500/40'
                      : 'text-slate-300 hover:bg-slate-800/70 hover:text-white'
                  }`
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>

          <div className="mr-auto flex items-center gap-3">
            {user ? (
              <div className="text-left" dir="ltr">
                <div className="text-sm font-medium text-slate-100">{user.username}</div>
                <div className="text-[11px] text-slate-400" dir="rtl">
                  {ROLE_LABELS[user.role] ?? user.role}
                </div>
              </div>
            ) : null}
            <button type="button" onClick={handleLogout} className="btn-ghost btn-small">
              خروج
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 sm:py-8">
        <Outlet />
      </main>
    </div>
  );
}
