import type { LearnerFindingDto } from "../types/protocol";
import { arrLen } from "./platform";

export interface LockedStepPatch {
  title?: string | undefined;
  stepFields: Record<string, unknown>;
  lockedKeys: readonly string[];
}

export type StepLockMap = Record<string, LockedStepPatch>;

export function findingStableId(finding: LearnerFindingDto): string {
  return `${finding.learner_id}:${finding.kind}:${finding.first_seq}`;
}

export function applyStepLocks(
  freshFindings: readonly LearnerFindingDto[],
  locks: StepLockMap,
): readonly LearnerFindingDto[] {
  return freshFindings.map((finding) => {
    const id = findingStableId(finding);
    const patch = locks[id];
    if (patch === undefined) {
      return finding;
    }
    const baseStep = finding.steps[0];
    if (baseStep === undefined) {
      return patch.title !== undefined ? { ...finding, title: patch.title } : finding;
    }
    const mergedStep: Record<string, unknown> = { ...baseStep };
    for (const key of patch.lockedKeys) {
      if (key in patch.stepFields) {
        mergedStep[key] = patch.stepFields[key];
      }
    }
    return {
      ...finding,
      title: patch.title !== undefined ? patch.title : finding.title,
      steps: [mergedStep, ...finding.steps.slice(1)],
    };
  });
}

export function setLockedField(
  locks: StepLockMap,
  finding: LearnerFindingDto,
  fieldKey: string,
  nextVal: unknown,
): StepLockMap {
  const id = findingStableId(finding);
  const existing = locks[id];
  const prevFields = existing === undefined ? {} : existing.stepFields;
  const prevKeys = existing === undefined ? [] : existing.lockedKeys;
  const nextKeys = prevKeys.includes(fieldKey) ? prevKeys : [...prevKeys, fieldKey];
  return {
    ...locks,
    [id]: {
      title: fieldKey === "label" && typeof nextVal === "string" ? nextVal : existing?.title,
      stepFields: { ...prevFields, [fieldKey]: nextVal },
      lockedKeys: nextKeys,
    },
  };
}

export function unlockStepField(
  locks: StepLockMap,
  finding: LearnerFindingDto,
  fieldKey: string,
): StepLockMap {
  const id = findingStableId(finding);
  const existing = locks[id];
  if (existing === undefined) {
    return locks;
  }
  const nextKeys = existing.lockedKeys.filter((k) => k !== fieldKey);
  const nextFields: Record<string, unknown> = { ...existing.stepFields };
  delete nextFields[fieldKey];
  if (arrLen(nextKeys) === 0) {
    const out: StepLockMap = { ...locks };
    delete out[id];
    return out;
  }
  return {
    ...locks,
    [id]: {
      title: fieldKey === "label" ? undefined : existing.title,
      stepFields: nextFields,
      lockedKeys: nextKeys,
    },
  };
}
