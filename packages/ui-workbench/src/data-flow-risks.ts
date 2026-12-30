import type { BoundaryEdge, CodeMap } from '@plumb/core-model';
import type { DataFlowReport, DataFlowSource } from '@plumb/map-builder';
import type { DataFlowRiskFinding, DataFlowRisksSummary } from './types.js';

const SINK_EDGE_KINDS: ReadonlySet<BoundaryEdge['kind']> = new Set([
  'log_call',
  'http_egress',
  'db_query',
  'ipc_invoke',
]);

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function matchBoundaryEdge(
  edgesByFile: ReadonlyMap<string, readonly BoundaryEdge[]>,
  file: string,
  line: number,
  targetName: string,
): BoundaryEdge | undefined {
  const edges = edgesByFile.get(file);
  if (edges === undefined) return undefined;
  return (
    edges.find((e) => e.location.line === line && e.target === targetName) ??
    edges.find((e) => e.location.line === line) ??
    edges.find((e) => e.target === targetName)
  );
}

/**
 * Deterministically summarize static `buildDataFlow` parameter-to-sink reachability
 * without ever claiming "no flow" when `report.sources.some(s => !s.complete)`.
 */
export function summarizeDataFlowRisks(
  report: DataFlowReport | undefined,
  codeMap: CodeMap,
): DataFlowRisksSummary {
  if (report === undefined) {
    return {
      status: 'not_computed',
      reason: "Can't tell: static data-flow analysis was not computed for this commit.",
    };
  }
  if (report.commitSha !== codeMap.manifest.commitSha) {
    return {
      status: 'not_computed',
      reason:
        "Can't tell: static data-flow report commit SHA does not match CodeMap commit SHA.",
    };
  }

  const edgesByFile = new Map<string, BoundaryEdge[]>();
  for (const edge of codeMap.boundaryEdges) {
    if (!SINK_EDGE_KINDS.has(edge.kind)) continue;
    const list = edgesByFile.get(edge.location.file) ?? [];
    list.push(edge);
    edgesByFile.set(edge.location.file, list);
  }

  const findingsMap = new Map<string, DataFlowRiskFinding>();
  let unresolvedCount = report.unresolvedEntryPoints.length;
  let allComplete = report.unresolvedEntryPoints.length === 0;

  const addFinding = (finding: DataFlowRiskFinding): void => {
    const key = [
      finding.entryPointId,
      finding.param,
      finding.sinkKind,
      finding.sinkTarget,
      finding.file,
      String(finding.line),
    ].join('|');
    if (!findingsMap.has(key)) {
      findingsMap.set(key, finding);
    }
  };

  for (const source of report.sources as readonly DataFlowSource[]) {
    if (!source.complete) {
      allComplete = false;
    }
    unresolvedCount += source.unresolved.length;

    for (const passed of source.passedTo) {
      const matched = matchBoundaryEdge(
        edgesByFile,
        passed.file,
        passed.line,
        passed.name,
      );
      if (matched !== undefined) {
        addFinding({
          entryPointId: source.entryPointId,
          symbol: source.symbol,
          param: source.param,
          sinkKind: matched.kind,
          sinkTarget: matched.target,
          file: matched.location.file,
          line: matched.location.line,
          basis: 'static_may_flow',
        });
      }
    }

    for (const reached of source.reaches) {
      const edges = edgesByFile.get(reached.file) ?? [];
      for (const edge of edges) {
        if (edge.target === reached.symbol) {
          addFinding({
            entryPointId: source.entryPointId,
            symbol: source.symbol,
            param: source.param,
            sinkKind: edge.kind,
            sinkTarget: edge.target,
            file: edge.location.file,
            line: edge.location.line,
            basis: 'static_may_flow',
          });
        }
      }
    }
  }

  const findings = [...findingsMap.values()].sort(
    (a, b) =>
      compareAscii(a.entryPointId, b.entryPointId) ||
      compareAscii(a.file, b.file) ||
      a.line - b.line ||
      compareAscii(a.sinkTarget, b.sinkTarget) ||
      compareAscii(a.param, b.param),
  );

  const summary = allComplete
    ? `${String(findings.length)} static parameter-to-sink flow(s) observed across complete data-flow sources.`
    : `${String(findings.length)} static parameter-to-sink flow(s) observed; partial static analysis (${String(unresolvedCount)} unresolved item(s)), so unreached sinks cannot be ruled out.`;

  return {
    status: 'computed',
    complete: allComplete,
    findings,
    unresolvedCount,
    summary,
  };
}
