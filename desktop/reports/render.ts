import { ReportFormat, RANGE_LABELS, type Report, type ReportSection } from './types';

/**
 * Report serialization.
 *
 * PURE: takes a finished Report and returns a string. No filesystem, no
 * dialog, no network — writing the string out is the IPC handler's job, and
 * keeping the two apart means this module can be tested exhaustively without
 * touching a disk.
 *
 * ── Why only Markdown and JSON ───────────────────────────────────────────
 * An exported report contains file names and hostnames chosen by whoever
 * created them. In an .html file — which opens in a browser — one escaping
 * mistake would become script execution. Markdown and JSON are read as data
 * by the tools that open them, so a hostile file name is inert text.
 *
 * Markdown still gets escaped: a file name containing a pipe would otherwise
 * split a table cell in two, and one starting with a hash would become a
 * heading. That is not a code-execution risk, but it is a way to forge the
 * structure of a security report, which is worth denying on its own.
 */

/**
 * Escapes a value for a Markdown table cell.
 *
 * Input has already been through the shared sanitizer, so control characters
 * and bidi overrides are gone; this handles the table-structure characters
 * that remain meaningful.
 */
function mdCell(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

/** Escapes a value used as ordinary Markdown text. */
function mdText(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/([*_`#[\]<>])/g, '\\$1');
}

function renderSection(section: ReportSection, lines: string[]): void {
  lines.push(`### ${mdText(section.heading)}`, '');
  if (section.note) lines.push(`_${mdText(section.note)}_`, '');

  switch (section.kind) {
    case 'metrics':
      lines.push('| Metric | Value |', '| --- | --- |');
      for (const m of section.metrics) lines.push(`| ${mdCell(m.label)} | ${mdCell(String(m.value))} |`);
      break;

    case 'bars':
    case 'risk-bars': {
      if (section.buckets.length === 0 || section.buckets.every((b) => b.count === 0)) {
        lines.push(mdText(section.kind === 'bars' ? section.emptyText : 'No scans in this period.'));
        break;
      }
      lines.push('| Item | Count |', '| --- | ---: |');
      for (const b of section.buckets) lines.push(`| ${mdCell(b.label)} | ${b.count} |`);
      break;
    }

    case 'trend': {
      const active = section.points.filter((p) => p.scans > 0 || p.webEvents > 0);
      if (active.length === 0) {
        lines.push('No activity recorded in this period.');
        break;
      }
      lines.push('| Day | Scans | Above low risk | Web events |', '| --- | ---: | ---: | ---: |');
      for (const p of active) lines.push(`| ${p.date} | ${p.scans} | ${p.threats} | ${p.webEvents} |`);
      break;
    }

    case 'table': {
      if (section.rows.length === 0) {
        lines.push(mdText(section.emptyText));
        break;
      }
      lines.push(`| ${section.columns.map(mdCell).join(' | ')} |`);
      lines.push(`| ${section.columns.map(() => '---').join(' | ')} |`);
      for (const row of section.rows) lines.push(`| ${row.map(mdCell).join(' | ')} |`);
      break;
    }

    case 'notes':
      for (const item of section.items) lines.push(`- ${mdText(item)}`);
      break;
  }
  lines.push('');
}

/** Renders a report as Markdown. */
export function toMarkdown(report: Report): string {
  const lines: string[] = [];

  lines.push(`# ATHOES ${mdText(report.title)}`, '');
  lines.push(mdText(report.subtitle), '');
  lines.push(`- **Period:** ${mdText(RANGE_LABELS[report.range])}`);
  lines.push(`- **Generated:** ${new Date(report.generatedAt).toLocaleString()}`);
  lines.push(`- **Covers activity since:** ${report.since ? new Date(report.since).toLocaleString() : 'the earliest retained record'}`);
  lines.push('');

  lines.push('## Summary', '');
  lines.push('| Metric | Value |', '| --- | --- |');
  for (const m of report.metrics) lines.push(`| ${mdCell(m.label)} | ${mdCell(String(m.value))} |`);
  lines.push('');

  lines.push('## Findings', '');
  if (report.findings.length === 0) {
    lines.push('Nothing of note was recorded in this period.', '');
  } else {
    for (const f of report.findings) {
      const level = f.riskLevel ? ` _(${mdText(f.riskLevel)})_` : '';
      lines.push(`- ${mdText(f.text)}${level}`);
    }
    lines.push('');
  }

  lines.push('## Details', '');
  for (const section of report.sections) renderSection(section, lines);

  lines.push('## Limitations', '');
  for (const item of report.limitations) lines.push(`- ${mdText(item)}`);
  lines.push('');

  // The standing disclaimer. A report describes recorded decisions; it is not
  // itself an assessment, and must never be read as a second opinion.
  lines.push('---', '');
  lines.push(
    'This report describes security decisions the deterministic ATHOES Risk Engine already made and recorded. It performs no analysis of its own and changes nothing. Generated locally on this device.',
    '',
  );

  return lines.join('\n');
}

/** Renders a report as pretty-printed JSON. */
export function toJson(report: Report): string {
  return JSON.stringify(report, null, 2);
}

export function renderReport(report: Report, format: ReportFormat): string {
  return format === ReportFormat.JSON ? toJson(report) : toMarkdown(report);
}

/** The suggested save-dialog filename. Built only from internal values. */
export function suggestedFileName(report: Report, format: ReportFormat): string {
  const day = report.generatedAt.slice(0, 10);
  const extension = format === ReportFormat.JSON ? 'json' : 'md';
  // `type` is a closed-set literal, so this cannot contain user input.
  return `athoes-${report.type}-${report.range}-${day}.${extension}`;
}
