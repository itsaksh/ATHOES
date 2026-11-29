import type { SVGProps } from 'react';

/**
 * The ATHOES icon set.
 *
 * Hand-authored inline SVG rather than an icon library: a security tool that
 * ships with a strict Content-Security-Policy should not pull a dependency
 * into its renderer for eighteen glyphs, and a curated set stays visually
 * consistent in a way a general-purpose library never does.
 *
 * ── The drawing rules, which are what make these look like one family ────
 *   - 20x20 viewBox, geometry kept inside an 18x18 optical area
 *   - 1.5 stroke, round caps, round joins, no fills except deliberate dots
 *   - currentColor throughout, so an icon inherits its context
 *   - built from circles, arcs and straight runs on a half-pixel grid
 *   - no perspective, no detail that dies below 20px, no emoji
 *
 * Every icon is decorative by default (`aria-hidden`); the accessible name
 * belongs to the control that contains it. Pass a `title` only when an icon
 * genuinely stands alone.
 */

export interface IconProps extends Omit<SVGProps<SVGSVGElement>, 'children'> {
  /** Rendered size in px. 20 is the design grid; 16 and 24 are also tuned. */
  size?: number;
  /** Accessible name. Omit for decorative icons inside a labelled control. */
  title?: string;
}

function Icon({ size = 20, title, children, ...rest }: IconProps & { children: React.ReactNode }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.5}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden={title ? undefined : true}
      role={title ? 'img' : undefined}
      focusable="false"
      {...rest}
    >
      {title ? <title>{title}</title> : null}
      {children}
    </svg>
  );
}

/* ── Identity ─────────────────────────────────────────────────────────────
   The ATHOES mark: a shield built from an aperture rather than a crest. It
   is the same geometry the Aegis Ring will use, so the brand reads as one
   idea at 16px and at 220px. */
export const IconAegis = (p: IconProps) => (
  <Icon {...p}>
    <path d="M10 2.4 16.2 4.9v5.2c0 3.4-2.4 6.3-6.2 7.5-3.8-1.2-6.2-4.1-6.2-7.5V4.9L10 2.4Z" />
    <circle cx="10" cy="9.6" r="2.4" />
  </Icon>
);

/* ── Navigation ───────────────────────────────────────────────────────── */

export const IconOverview = (p: IconProps) => (
  <Icon {...p}>
    <circle cx="10" cy="10" r="6.6" />
    <circle cx="10" cy="10" r="2.3" />
    <path d="M10 1.8v1.6M10 16.6v1.6M18.2 10h-1.6M3.4 10H1.8" />
  </Icon>
);

export const IconFiles = (p: IconProps) => (
  <Icon {...p}>
    <path d="M11.2 2.2H6.1a1.6 1.6 0 0 0-1.6 1.6v12.4a1.6 1.6 0 0 0 1.6 1.6h7.8a1.6 1.6 0 0 0 1.6-1.6V6.4l-4.3-4.2Z" />
    <path d="M11.2 2.2v4.2h4.3" />
  </Icon>
);

export const IconWeb = (p: IconProps) => (
  <Icon {...p}>
    <circle cx="10" cy="10" r="7.4" />
    <path d="M2.6 10h14.8" />
    <path d="M10 2.6c1.9 2 2.9 4.6 2.9 7.4s-1 5.4-2.9 7.4c-1.9-2-2.9-4.6-2.9-7.4s1-5.4 2.9-7.4Z" />
  </Icon>
);

export const IconQuarantine = (p: IconProps) => (
  <Icon {...p}>
    <rect x="3.2" y="8.4" width="13.6" height="9.2" rx="1.6" />
    <path d="M6.6 8.4V5.9a3.4 3.4 0 0 1 6.8 0v2.5" />
    <circle cx="10" cy="12.8" r="1.1" fill="currentColor" stroke="none" />
  </Icon>
);

export const IconInvestigation = (p: IconProps) => (
  <Icon {...p}>
    <circle cx="8.9" cy="8.9" r="5.5" />
    <path d="M12.9 12.9 17.2 17.2" />
    <path d="M6.7 8.9h4.4M8.9 6.7v4.4" />
  </Icon>
);

export const IconAnalytics = (p: IconProps) => (
  <Icon {...p}>
    <path d="M2.8 17.2h14.4" />
    <path d="M5.6 17.2v-5.1M9.4 17.2V6.4M13.2 17.2v-7.6M17 17.2V3.4" />
  </Icon>
);

/* The analyst mark is an aperture with a reading line through it — an
   instrument that examines, deliberately not a brain or a robot. */
export const IconAnalyst = (p: IconProps) => (
  <Icon {...p}>
    <circle cx="10" cy="10" r="6.8" />
    <path d="M6.4 11.6c1.2-1.5 2.4-2.2 3.6-2.2s2.4.7 3.6 2.2" />
    <circle cx="10" cy="6.9" r="1" fill="currentColor" stroke="none" />
  </Icon>
);

export const IconReports = (p: IconProps) => (
  <Icon {...p}>
    <path d="M11.4 2.4H6a1.6 1.6 0 0 0-1.6 1.6v12a1.6 1.6 0 0 0 1.6 1.6h8a1.6 1.6 0 0 0 1.6-1.6V6.6l-4.2-4.2Z" />
    <path d="M11.4 2.4v4.2h4.2" />
    <path d="M7.6 11h4.8M7.6 13.8h3.2" />
  </Icon>
);

export const IconSettings = (p: IconProps) => (
  <Icon {...p}>
    <circle cx="10" cy="10" r="2.6" />
    <path d="M10 1.9v2.2M10 15.9v2.2M15.7 4.3l-1.6 1.6M5.9 14.1l-1.6 1.6M18.1 10h-2.2M4.1 10H1.9M15.7 15.7l-1.6-1.6M5.9 5.9 4.3 4.3" />
  </Icon>
);

/* ── Security state ───────────────────────────────────────────────────── */

export const IconProtected = (p: IconProps) => (
  <Icon {...p}>
    <path d="M10 2.4 16.2 4.9v5.2c0 3.4-2.4 6.3-6.2 7.5-3.8-1.2-6.2-4.1-6.2-7.5V4.9L10 2.4Z" />
    <path d="M7.4 9.8 9.3 11.7 12.8 8.2" />
  </Icon>
);

export const IconAttention = (p: IconProps) => (
  <Icon {...p}>
    <path d="M10 2.4 16.2 4.9v5.2c0 3.4-2.4 6.3-6.2 7.5-3.8-1.2-6.2-4.1-6.2-7.5V4.9L10 2.4Z" />
    <path d="M10 6.9v3.6" />
    <circle cx="10" cy="13" r="0.9" fill="currentColor" stroke="none" />
  </Icon>
);

export const IconThreat = (p: IconProps) => (
  <Icon {...p}>
    <path d="M10 2.4 16.2 4.9v5.2c0 3.4-2.4 6.3-6.2 7.5-3.8-1.2-6.2-4.1-6.2-7.5V4.9L10 2.4Z" />
    <path d="M7.9 7.9 12.1 12.1M12.1 7.9 7.9 12.1" />
  </Icon>
);

export const IconScan = (p: IconProps) => (
  <Icon {...p}>
    <path d="M2.8 7.2V4.4a1.6 1.6 0 0 1 1.6-1.6h2.8M13.2 2.8H16a1.6 1.6 0 0 1 1.6 1.6v2.8M17.2 12.8V15.6a1.6 1.6 0 0 1-1.6 1.6h-2.8M6.8 17.2H4a1.6 1.6 0 0 1-1.6-1.6v-2.8" />
    <path d="M2.8 10h14.4" />
  </Icon>
);

export const IconDownload = (p: IconProps) => (
  <Icon {...p}>
    <path d="M10 2.9v8.6" />
    <path d="M6.6 8.4 10 11.8l3.4-3.4" />
    <path d="M3.4 13.2v2.2a1.6 1.6 0 0 0 1.6 1.6h10a1.6 1.6 0 0 0 1.6-1.6v-2.2" />
  </Icon>
);

/* ── Controls ─────────────────────────────────────────────────────────── */

export const IconSearch = (p: IconProps) => (
  <Icon {...p}>
    <circle cx="8.9" cy="8.9" r="5.5" />
    <path d="M12.9 12.9 17.2 17.2" />
  </Icon>
);

export const IconFilter = (p: IconProps) => (
  <Icon {...p}>
    <path d="M3.2 4.9h13.6M6 10h8M8.4 15.1h3.2" />
  </Icon>
);

export const IconRefresh = (p: IconProps) => (
  <Icon {...p}>
    <path d="M16.6 8.6a6.8 6.8 0 1 0 .2 3.4" />
    <path d="M16.9 3.9v4.7h-4.7" />
  </Icon>
);

export const IconCopy = (p: IconProps) => (
  <Icon {...p}>
    <rect x="7.2" y="7.2" width="9.6" height="9.6" rx="1.6" />
    <path d="M13.2 7.2V4.8a1.6 1.6 0 0 0-1.6-1.6H4.8a1.6 1.6 0 0 0-1.6 1.6v6.8a1.6 1.6 0 0 0 1.6 1.6h2.4" />
  </Icon>
);

export const IconExport = (p: IconProps) => (
  <Icon {...p}>
    <path d="M10 12.6V3.4" />
    <path d="M6.6 6.8 10 3.4l3.4 3.4" />
    <path d="M3.4 13.4v2a1.6 1.6 0 0 0 1.6 1.6h10a1.6 1.6 0 0 0 1.6-1.6v-2" />
  </Icon>
);

export const IconCheck = (p: IconProps) => (
  <Icon {...p}>
    <path d="M4.4 10.4 8.2 14.2 15.6 5.8" />
  </Icon>
);

export const IconClose = (p: IconProps) => (
  <Icon {...p}>
    <path d="M5.4 5.4 14.6 14.6M14.6 5.4 5.4 14.6" />
  </Icon>
);

export const IconChevronRight = (p: IconProps) => (
  <Icon {...p}>
    <path d="M7.8 4.6 13.2 10l-5.4 5.4" />
  </Icon>
);

export const IconClock = (p: IconProps) => (
  <Icon {...p}>
    <circle cx="10" cy="10" r="7.2" />
    <path d="M10 5.8V10l2.8 1.7" />
  </Icon>
);

export const IconInfo = (p: IconProps) => (
  <Icon {...p}>
    <circle cx="10" cy="10" r="7.2" />
    <path d="M10 9.2v4.2" />
    <circle cx="10" cy="6.6" r="0.9" fill="currentColor" stroke="none" />
  </Icon>
);

/* A map for data-driven rendering (navigation, status), so a caller never
   has to switch on a string to reach a component. */
export const ICONS = {
  aegis: IconAegis,
  overview: IconOverview,
  files: IconFiles,
  web: IconWeb,
  quarantine: IconQuarantine,
  investigation: IconInvestigation,
  analytics: IconAnalytics,
  analyst: IconAnalyst,
  reports: IconReports,
  settings: IconSettings,
  protected: IconProtected,
  attention: IconAttention,
  threat: IconThreat,
  scan: IconScan,
  download: IconDownload,
  search: IconSearch,
  filter: IconFilter,
  refresh: IconRefresh,
  copy: IconCopy,
  export: IconExport,
  check: IconCheck,
  close: IconClose,
  chevronRight: IconChevronRight,
  clock: IconClock,
  info: IconInfo,
} as const;

export type IconName = keyof typeof ICONS;
