import js from '@eslint/js';
import prettier from 'eslint-config-prettier';
import jsxA11y from 'eslint-plugin-jsx-a11y';
import reactHooks from 'eslint-plugin-react-hooks';
import reactRefresh from 'eslint-plugin-react-refresh';
import globals from 'globals';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  {
    ignores: [
      'dist',
      'coverage',
      'node_modules',
      'src/api/generated/*.ts',
      '!src/api/generated/*.test.ts',
    ],
  },
  {
    files: ['**/*.{ts,tsx}'],
    extends: [js.configs.recommended, ...tseslint.configs.strict, jsxA11y.flatConfigs.recommended],
    languageOptions: {
      ecmaVersion: 2023,
      globals: globals.browser,
    },
    plugins: {
      'react-hooks': reactHooks,
      'react-refresh': reactRefresh,
    },
    rules: {
      ...reactHooks.configs.recommended.rules,
      // Providers and components export their hooks and helpers next to them; such modules fall
      // back to a full reload in development instead of a hot update. Accepted trade-off.
      'react-refresh/only-export-components': 'off',
      // Scrollable byte, diff and terminal viewports are focusable regions (keyboard scrolling,
      // WCAG 2.1.1). Those that also handle keys say why, next to an inline disable.
      'jsx-a11y/no-noninteractive-tabindex': [
        'error',
        { tags: [], roles: ['tabpanel', 'region'], allowExpressionValues: true },
      ],
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_' },
      ],
      '@typescript-eslint/no-non-null-assertion': 'error',
      'no-console': ['error', { allow: ['warn', 'error'] }],
    },
  },
  {
    // What is shown as an age, a lease or an expiry follows the clock (`useNowTicking`); what
    // stamps a request reads it then (`useClock`). Reading the context directly is how a value
    // read once ends up judging for hours.
    files: ['src/{modules,investigation,components}/**/*.{ts,tsx}'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          paths: [
            {
              name: '@/app/time',
              importNames: ['ClockContext'],
              message:
                'Use useNowTicking() for an age or an expiry, useClock() to stamp a request.',
            },
          ],
        },
      ],
    },
  },
  {
    files: ['**/*.test.{ts,tsx}', 'src/test/**'],
    rules: {
      '@typescript-eslint/no-non-null-assertion': 'off',
      'react-refresh/only-export-components': 'off',
    },
  },
  {
    files: ['*.config.{js,ts}', 'tooling/**/*.ts', 'scripts/**'],
    languageOptions: { globals: globals.node },
  },
  prettier,
);
