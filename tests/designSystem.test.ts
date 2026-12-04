import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'fs';
import * as path from 'path';

/**
 * Design-system guards.
 *
 * A token system only stays a system if something enforces it. These tests
 * are the enforcement: they fail the build when a raw colour, an off-grid
 * measurement or an unguarded animation appears outside theme.css.
 *
 * They exist because the pre-Phase-12 stylesheet drifted to twelve hardcoded
 * colours, thirty-one distinct pixel values, eleven font sizes and a
 * `var(--accent)` that was never defined — not through carelessness, but
 * because nothing checked.
 */

const RENDERER = path.join(process.cwd(), 'renderer');
const THEME = path.join(RENDERER, 'theme.css');
const STYLES = path.join(RENDERER, 'styles.css');

const theme = readFileSync(THEME, 'utf8');
const styles = readFileSync(STYLES, 'utf8');

/** Declaration values only — ignores comments, selectors and token names. */
function declarationValues(css: string): string[] {
  return css
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .split('\n')
    .map((line) => {
      const colon = line.indexOf(':');
      if (colon === -1) return '';
      if (line.trim().startsWith('--')) return '';
      return line.slice(colon + 1);
    })
    .filter(Boolean);
}

describe('theme.css is the single source of visual truth', () => {
  it('defines every required token group', () => {
    const required = [
      // surfaces
      '--bg-app', '--bg-sidebar', '--bg-surface', '--bg-elevated', '--bg-hover', '--bg-selected',
      // borders
      '--border-subtle', '--border-normal', '--border-strong', '--border-active',
      // text
      '--text-primary', '--text-secondary', '--text-muted', '--text-disabled', '--text-inverse',
      // brand
      '--brand-primary', '--brand-hover', '--brand-soft', '--brand-glow',
      // semantic
      '--safe', '--warning', '--danger', '--info', '--unknown',
      // typography
      '--font-ui', '--font-display', '--font-data',
      '--text-display-size', '--text-title-size', '--text-section-size',
      '--text-body-size', '--text-caption-size', '--text-label-size', '--text-data-size',
      // spacing
      '--space-xs', '--space-sm', '--space-md', '--space-lg', '--space-xl', '--space-2xl',
      // radius
      '--radius-sm', '--radius-md', '--radius-lg', '--radius-pill',
      // shadow
      '--shadow-subtle', '--shadow-card', '--shadow-elevated', '--shadow-glow',
      // motion
      '--motion-fast', '--motion-normal', '--motion-slow',
    ];
    for (const token of required) {
      expect(theme.includes(`${token}:`), `theme.css must define ${token}`).toBe(true);
    }
  });

  it('keeps the spacing scale to the 4px grid', () => {
    const spacing = [...theme.matchAll(/--space-[a-z0-9]+:\s*([0-9]+)px/g)].map((m) => Number(m[1]));
    expect(spacing.length).toBeGreaterThanOrEqual(6);
    for (const value of spacing) expect(value % 4, `${value}px is off the 4px grid`).toBe(0);
  });

  it('keeps radii to four steps', () => {
    const radii = [...theme.matchAll(/--radius-[a-z]+:\s*([0-9]+)px/g)].map((m) => m[1]);
    expect(radii.length).toBe(4);
  });

  it('keeps the type scale to seven steps', () => {
    const sizes = [...theme.matchAll(/--text-[a-z]+-size:\s*([0-9.]+)px/g)].map((m) => m[1]);
    expect(new Set(sizes).size).toBeLessThanOrEqual(7);
  });
});

describe('no stylesheet outside theme.css introduces a raw value', () => {
  it('styles.css contains no hex colour', () => {
    const hex = styles.replace(/\/\*[\s\S]*?\*\//g, ' ').match(/#[0-9a-fA-F]{3,8}\b/g) || [];
    expect(hex, `raw hex in styles.css: ${hex.join(', ')}`).toEqual([]);
  });

  it('styles.css contains no raw rgb/rgba/hsl colour', () => {
    const fns = declarationValues(styles).join('\n').match(/\b(?:rgba?|hsla?)\([^)]*\)/g) || [];
    expect(fns, `raw colour functions in styles.css: ${fns.join(', ')}`).toEqual([]);
  });

  it('styles.css uses no named colour keyword', () => {
    // A hex sweep alone missed `background: white` on the switch knob and
    // `color: white` on the primary button, which measured 1.81:1 against
    // brand cyan in the running application.
    // `(?!-)` keeps property names such as `white-space` out of the match.
    const named = declarationValues(styles)
      .join('\n')
      .match(/\b(white|black|silver|gray|grey|red|green|blue|orange|yellow|purple|pink)\b(?!-)/g) || [];
    expect(named, `named colours in styles.css: ${named.join(', ')}`).toEqual([]);
  });

  it('styles.css names no font family of its own', () => {
    const families = declarationValues(styles).filter((v) => /font-family/.test(v));
    expect(families).toEqual([]);
  });

  it('gives every text input an explicit background', () => {
    // An input with no background falls through to the user agent's white,
    // which on a dark surface renders light text on white.
    for (const selector of ['.search-input', '.sort-select', '.analyst-input']) {
      const block = styles.slice(styles.indexOf(selector + ' {'));
      const rule = block.slice(0, block.indexOf('}'));
      expect(/background:/.test(rule), `${selector} must set a background`).toBe(true);
      expect(/color:/.test(rule), `${selector} must set a text colour`).toBe(true);
      // Having *a* background is not enough. The analyst input once resolved
      // to the light text token, which put light text on a light box on a
      // dark page and made anything typed into it unreadable. Inputs must sit
      // on a dark surface token.
      expect(/background:\s*var\(--bg-[a-z]+\)/.test(rule), `${selector} must use a --bg-* surface token`).toBe(true);
    }
  });

  it('never paints a surface with a text token', () => {
    // --text-* tokens are light on this theme; using one as a background makes
    // a pale box. The only legitimate light fills are two small shapes, not
    // surfaces: the switch knob (.switch .knob) and the "unknown" segment of
    // the risk chart (.bar-fill.risk-unknown). A third means a panel or an
    // input has gone pale.
    const lightFills = (styles.match(/background:\s*var\(--text-(?:primary|secondary|muted)\)/g) || []).length;
    expect(lightFills).toBeLessThanOrEqual(2);
  });
});

describe('every referenced token exists', () => {
  it('has no dangling var() reference anywhere in the renderer', () => {
    const defined = new Set([...theme.matchAll(/^\s*(--[a-z0-9-]+):/gm)].map((m) => m[1]));
    const files = readdirSync(RENDERER).filter((f) => f.endsWith('.css'));
    const dangling: string[] = [];

    for (const file of files) {
      const src = readFileSync(path.join(RENDERER, file), 'utf8').replace(/\/\*[\s\S]*?\*\//g, ' ');
      for (const match of src.matchAll(/var\((--[a-z0-9-]+)/g)) {
        if (!defined.has(match[1])) dangling.push(`${file}: ${match[1]}`);
      }
    }
    // This is the guard that would have caught the undefined `--accent` that
    // left the Phase 7 timeline markers colourless.
    expect(dangling, `undefined tokens: ${dangling.join(', ')}`).toEqual([]);
  });
});

describe('accessibility foundations are in place', () => {
  it('honours prefers-reduced-motion globally', () => {
    expect(theme).toContain('prefers-reduced-motion: reduce');
    expect(theme).toContain('animation-duration: 0.01ms !important');
    expect(theme).toContain('transition-duration: 0.01ms !important');
  });

  it('defines a visible focus ring via :focus-visible', () => {
    expect(theme).toContain(':focus-visible');
    expect(theme).toContain('--focus-ring');
  });

  it('survives Windows high contrast', () => {
    expect(theme).toContain('forced-colors: active');
  });

  it('defines .meta once, globally, rather than only inside a row', () => {
    // The root cause of secondary text rendering as body text everywhere
    // outside an activity row.
    expect(/^\.meta\s*\{/m.test(theme)).toBe(true);
    expect(/\.analyst \.meta\s*\{/.test(styles)).toBe(false);
    expect(/\.reports \.meta\s*\{/.test(styles)).toBe(false);
  });
});

describe('the icon set is one consistent family', () => {
  const icons = readFileSync(path.join(RENDERER, 'icons.tsx'), 'utf8');

  it('draws every icon on the same grid with the same stroke', () => {
    const viewBoxes = new Set([...icons.matchAll(/viewBox="([^"]+)"/g)].map((m) => m[1]));
    expect(viewBoxes).toEqual(new Set(['0 0 20 20']));
    expect(icons).toContain('strokeWidth={1.5}');
    expect(icons).toContain('strokeLinecap="round"');
  });

  it('inherits colour instead of hardcoding it', () => {
    const hex = icons.match(/#[0-9a-fA-F]{3,8}\b/g) || [];
    expect(hex, `hardcoded colour in icons: ${hex.join(', ')}`).toEqual([]);
    expect(icons).toContain('stroke="currentColor"');
  });

  it('is decorative by default so controls own the accessible name', () => {
    expect(icons).toContain('aria-hidden={title ? undefined : true}');
    expect(icons).toContain('focusable="false"');
  });

  it('exports an icon for every navigation destination', () => {
    for (const name of [
      'overview', 'files', 'web', 'quarantine',
      'investigation', 'analytics', 'analyst', 'reports', 'settings',
    ]) {
      expect(icons.includes(`${name}:`), `ICONS must include ${name}`).toBe(true);
    }
  });

  it('uses no emoji as application iconography', () => {
    expect(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u.test(icons)).toBe(false);
  });
});

describe('the window matches the application background', () => {
  it('paints the Electron frame with --bg-app so there is no launch flash', () => {
    const main = readFileSync(path.join(process.cwd(), 'desktop', 'main.ts'), 'utf8');
    const bg = main.match(/backgroundColor:\s*'(#[0-9a-fA-F]{6})'/);
    expect(bg?.[1]).toBe('#0b0f14');
    expect(theme).toContain('--bg-app: #0b0f14');
  });

  it('keeps the native window frame', () => {
    const main = readFileSync(path.join(process.cwd(), 'desktop', 'main.ts'), 'utf8');
    expect(/frame:\s*false/.test(main)).toBe(false);
  });
});
