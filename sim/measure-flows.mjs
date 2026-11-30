// measure-flows.mjs — runs the scenario catalogue once and prints which
// scenarios SafeGit gets wrong. Exit 0 = no gap, 1 = gaps found.
//   node sim/measure-flows.mjs [--json] [--only <prefix>]
import { createSandbox } from './gitsim.mjs';
import { runScenario } from './scenarios.mjs';
import { FLOWS as SCENARIOS } from './scenarios-flows.mjs';

const args = process.argv.slice(2);
const only = args.includes('--only') ? args[args.indexOf('--only') + 1] : '';
const sb = createSandbox({ seed: 20261126 });
const rows = [];
try {
  for (const sc of SCENARIOS.filter((s) => s.id.startsWith(only))) {
    try {
      rows.push(runScenario(sb, sc));
    } catch (e) {
      rows.push({ id: sc.id, area: sc.area, expect: sc.expect, verdict: 'ERROR', ok: false, reason: String(e.message).slice(0, 200), rules: [] });
    }
  }
} finally {
  sb.dispose();
}
if (args.includes('--json')) console.log(JSON.stringify(rows, null, 2));
else for (const r of rows) console.log(`${r.ok ? 'ok  ' : 'GAP '} ${r.id.padEnd(44)} expect=${r.expect.padEnd(5)} got=${r.verdict.padEnd(13)} ${r.reason} ${r.ok ? '' : r.rules.join(',')}`);
const gaps = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - gaps.length}/${rows.length} ok, ${gaps.length} gap(s)`);
process.exit(gaps.length ? 1 : 0);
