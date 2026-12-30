/**
 * The investigation answers other surfaces (MCP) may ask for. Everything here
 * is ids, enums and code names: no identifier and no masked field leaves it.
 */
import type { Replayability, ReviewedVerdict, TicketExport } from '@plumb/core-model';
import type { InstrumentationGapReport, TraceComparisonResult } from '@plumb/evidence-engine';
import type { IncidentAnswer, BlastRadiusAnswer } from './incident.js';
import type { IdentifierLookupResult } from './lookup.js';
import type { DataFlowRisksSummary, PrReviewModel, WorkbenchCase } from './types.js';

export type InvestigatorTarget =
  | { readonly caseId: string }
  | { readonly traceId: string };

export type VerdictAnswer =
  | { readonly status: 'ok'; readonly review: ReviewedVerdict; readonly export: TicketExport }
  | { readonly status: 'not_found' | 'ambiguous' | 'error'; readonly reason: string };

export type CompareCasesAnswer =
  | { readonly status: 'ok'; readonly comparison: TraceComparisonResult }
  | { readonly status: 'not_found' | 'ambiguous' | 'error'; readonly reason: string };

export type InstrumentationGapsAnswer =
  | {
      readonly status: 'ok';
      readonly caseId: string;
      readonly report: InstrumentationGapReport;
    }
  | { readonly status: 'not_found' | 'ambiguous' | 'error'; readonly reason: string };

export type ReplayCheckAnswer =
  | {
      readonly status: 'ok';
      readonly caseId: string;
      readonly traceId: string;
      readonly verdict: Replayability;
      readonly scope: 'recorded_playback_only';
      readonly reason: string;
    }
  | {
      readonly status: 'not_found' | 'ambiguous' | 'error';
      readonly verdict: 'cant_tell';
      readonly scope: 'recorded_playback_only';
      readonly reason: string;
    };

export type PrReviewAnswer =
  | {
      readonly status: 'ok';
      readonly caseId: string;
      readonly prReview: PrReviewModel;
      readonly dataFlowRisks: DataFlowRisksSummary;
    }
  | {
      readonly status: 'not_found' | 'cant_tell';
      readonly caseId: string;
      readonly reason: string;
    };

export interface Investigator {
  /** Load captures, repositories and built-in cases. */
  load(): Promise<void>;
  /**
   * Every case `verdictFor` can name: loaded ones, `--repo` ones and one per
   * imported trace, leaving out any whose trace id looks like a sensitive
   * identifier. `omitted` counts imported traces that are not listed.
   */
  listCases(): Promise<{ readonly cases: readonly WorkbenchCase[]; readonly omitted: number }>;
  /** `undefined` when `kind` is not one of the detected candidates. */
  lookupSubject(identifier: string, kind?: string): Promise<IdentifierLookupResult | undefined>;
  triageIncident(url: string): Promise<IncidentTriage>;
  /** A loaded case id, or a hex trace id. */
  verdictFor(target: InvestigatorTarget): Promise<VerdictAnswer>;
  /** Twin-tested Evidenced comparison of two cases/traces. */
  compareCasesFor(
    good: InvestigatorTarget,
    bad: InvestigatorTarget,
  ): Promise<CompareCasesAnswer>;
  /** Prioritized Can't tell instrumentation gap diagnosis for a case/trace. */
  instrumentationGapsFor(target: InvestigatorTarget): Promise<InstrumentationGapsAnswer>;
  /** Full replayability judgment (Loki completeness + monotonic write + refusal check). */
  replayCheckFor(target: InvestigatorTarget): Promise<ReplayCheckAnswer>;
  /** Behavioral PR review & static data-flow risk summary for a caseId. */
  prReviewFor(caseId: string): Promise<PrReviewAnswer>;
  /** True for text in the format of one of the pack's sensitive identifiers. */
  isSensitive(text: string): boolean;
}

/** An incident without any of its free text, not even masked. */
export type IncidentTriage =
  | { readonly status: 'refused' | 'not_found' | 'unsupported' | 'error'; readonly reason: string }
  | {
      readonly status: 'found';
      readonly incidentId: string;
      readonly incidentStatus: string;
      readonly urgency: string;
      readonly startedAt?: string;
      readonly resolvedAt?: string;
      readonly sections: Record<'alerts' | 'timeline' | 'changes', string>;
      readonly counts: Record<'alerts' | 'timeline' | 'changes', number>;
      readonly service: Extract<IncidentAnswer, { status: 'found' }>['service'];
      readonly release: Extract<IncidentAnswer, { status: 'found' }>['release'];
      readonly blastRadius: unknown;
    };

export function toIncidentTriage(
  answer: IncidentAnswer,
  blast: BlastRadiusAnswer | undefined,
): IncidentTriage {
  if (answer.status !== 'found') return { status: answer.status, reason: answer.reason };
  const { incident, service, release } = answer;
  return {
    status: 'found',
    incidentId: incident.incidentId,
    incidentStatus: incident.status,
    urgency: incident.urgency,
    ...(incident.startedAt !== undefined ? { startedAt: incident.startedAt } : {}),
    ...(incident.resolvedAt !== undefined ? { resolvedAt: incident.resolvedAt } : {}),
    sections: incident.sections,
    counts: {
      alerts: incident.alerts.length,
      timeline: incident.timeline.length,
      changes: incident.changes.length,
    },
    service,
    release,
    blastRadius:
      blast?.status === 'ok'
        ? {
            status: 'ok',
            truncated: blast.truncated,
            warnings: blast.warnings,
            groups: blast.groups,
            unexplainedTraceIds: blast.unexplainedTraceIds,
            journeys: blast.journeys.map((j) => ({
              journeyId: j.journeyId,
              steps: j.steps.map((s) => ({ stepId: s.stepId, traceIds: s.traceIds })),
            })),
          }
        : (blast ?? { status: 'unsupported', reason: 'No blast radius was computed.' }),
  };
}
