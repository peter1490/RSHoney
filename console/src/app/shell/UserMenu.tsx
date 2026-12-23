import { Check, LogOut, Monitor, Moon, Sun, UserRound } from 'lucide-react';
import { useNavigate } from 'react-router';
import { PERMISSION_LABEL, ROLE_LABEL, useAuth } from '@/auth';
import { MenuButton, type MenuEntry } from '@/components';
import { useTheme, type ThemePreference } from '@/design/ThemeProvider';
import { paths } from '../paths';
import styles from './Shell.module.css';

const THEMES: { id: ThemePreference; label: string; icon: typeof Sun }[] = [
  { id: 'light', label: 'Light', icon: Sun },
  { id: 'dark', label: 'Dark', icon: Moon },
  { id: 'system', label: 'Match system', icon: Monitor },
];

/** Identity, roles, theme and sign-out. */
export function UserMenu() {
  const { identity, signOut, adapter } = useAuth();
  const { preference, setPreference } = useTheme();
  const navigate = useNavigate();
  if (!identity) return null;
  const name = identity.display_name || identity.email || identity.id;
  const grants = identity.grants.filter((g) => !g.revoked_at);
  const items: MenuEntry[] = [
    {
      type: 'heading',
      id: 'who',
      label: `${name} · ${identity.roles.map((r) => ROLE_LABEL[r]).join(', ') || 'no role'}`,
    },
    ...(grants.length
      ? [
          {
            type: 'heading' as const,
            id: 'grants',
            label: `Named grants: ${grants.map((g) => PERMISSION_LABEL[g.permission]).join(', ')}`,
          },
        ]
      : []),
    { type: 'separator', id: 's1' },
    { type: 'heading', id: 'theme', label: 'Theme' },
    ...THEMES.map((t): MenuEntry => {
      const Icon = t.icon;
      return {
        id: `theme-${t.id}`,
        label: t.label,
        icon:
          preference === t.id ? (
            <Check size={14} aria-hidden="true" />
          ) : (
            <Icon size={14} aria-hidden="true" />
          ),
        checked: preference === t.id,
        onSelect: () => setPreference(t.id),
      };
    }),
    { type: 'separator', id: 's2' },
    {
      id: 'sign-out',
      label: adapter.kind === 'dev' ? 'Sign out (dev)' : 'Sign out',
      icon: <LogOut size={14} aria-hidden="true" />,
      onSelect: () => {
        void signOut().then(() => navigate(paths.signIn, { replace: true }));
      },
    },
  ];
  return (
    <MenuButton
      label={<span className={styles.userName}>{name}</span>}
      ariaLabel={`User menu for ${name}`}
      icon={<UserRound size={14} aria-hidden="true" />}
      items={items}
      size="sm"
      variant="ghost"
      align="end"
    />
  );
}
