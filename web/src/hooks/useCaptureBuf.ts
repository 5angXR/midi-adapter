import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import type { CapturedLogEntry, CaptureFilterCfg } from "../types/protocol";
import {
  DEFAULT_MAX_CAPTURE_FRAMES,
  filterCaptureEntries,
  trimCaptureKeepingHead,
} from "../utils/captureFilter";
import { arrLen, readRef, writeRef } from "../utils/platform";

export type CaptureDir = "Host -> Dev" | "Dev -> Host";
export type CapturePhase = "idle" | "quiet" | "action";

const FLUSH_INTERVAL_MS = 40;
const QUIET_WINDOW_MS = 3000;

export interface CaptureBufApi {
  captureLog: readonly CapturedLogEntry[];
  maxCaptureFrames: number;
  capturePhase: CapturePhase;
  filterCfg: CaptureFilterCfg;
  filteredCaptureLog: readonly CapturedLogEntry[];
  setFilterCfg: (next: CaptureFilterCfg) => void;
  setCapturePhase: (next: CapturePhase) => void;
  flushPendingCapture: () => void;
  enqueueCapture: (
    bytes: readonly number[],
    dir: CaptureDir,
    bus: number,
    devAddr: number,
    srcLabel: string,
  ) => void;
  handleStartQuiet: () => void;
  handleToggleAction: () => void;
  handleClearCapture: () => void;
  handleImportLog: (entries: readonly CapturedLogEntry[]) => void;
  handleMaxFramesChange: (nextCap: number) => void;
}

export function useCaptureBuf(): CaptureBufApi {
  const [captureLog, setCaptureLog] = useState<readonly CapturedLogEntry[]>([]);
  const [maxCaptureFrames, setMaxCaptureFrames] = useState<number>(DEFAULT_MAX_CAPTURE_FRAMES);
  const [capturePhase, setCapturePhase] = useState<CapturePhase>("idle");
  const [filterCfg, setFilterCfg] = useState<CaptureFilterCfg>({
    src_label: "",
    muted_srcs: [],
    dir: "all",
    msg_kind: "all",
    sysex_prefix: "",
    hide_realtime: true,
  });

  const phaseRef = useRef<CapturePhase>("idle");
  const seqRef = useRef<number>(0);
  const maxFramesRef = useRef<number>(DEFAULT_MAX_CAPTURE_FRAMES);
  const pendingCaptureRef = useRef<CapturedLogEntry[]>([]);
  const flushTimerRef = useRef<number | null>(null);
  const quietTimerRef = useRef<number | null>(null);

  useEffect((): void => {
    writeRef(phaseRef, capturePhase);
  }, [capturePhase]);

  useEffect((): void => {
    writeRef(maxFramesRef, maxCaptureFrames);
  }, [maxCaptureFrames]);

  const flushPendingCapture = useCallback((): void => {
    const queued = readRef(pendingCaptureRef);
    if (arrLen(queued) === 0) {
      return;
    }
    writeRef(pendingCaptureRef, []);
    const cap = readRef(maxFramesRef);
    setCaptureLog((prev) => trimCaptureKeepingHead([...prev, ...queued], cap));
  }, []);

  useEffect((): (() => void) => {
    return (): void => {
      const flushId = readRef(flushTimerRef);
      if (flushId !== null) {
        window.clearTimeout(flushId);
        writeRef(flushTimerRef, null);
      }
      const quietId = readRef(quietTimerRef);
      if (quietId !== null) {
        window.clearTimeout(quietId);
        writeRef(quietTimerRef, null);
      }
    };
  }, []);

  const enqueueCapture = useCallback(
    (
      bytes: readonly number[],
      dir: CaptureDir,
      bus: number,
      devAddr: number,
      srcLabel: string,
    ): void => {
      const phase = readRef(phaseRef);
      if (phase !== "quiet" && phase !== "action") {
        return;
      }
      const nextSeq = readRef(seqRef) + 1;
      writeRef(seqRef, nextSeq);
      const entry: CapturedLogEntry = {
        seq: nextSeq,
        ts_ms: Date.now(),
        bus,
        dev_addr: devAddr,
        src_label: srcLabel,
        dir,
        phase,
        bytes,
      };
      readRef(pendingCaptureRef).push(entry);
      if (readRef(flushTimerRef) === null) {
        const timerId = window.setTimeout((): void => {
          writeRef(flushTimerRef, null);
          flushPendingCapture();
        }, FLUSH_INTERVAL_MS);
        writeRef(flushTimerRef, timerId);
      }
    },
    [flushPendingCapture],
  );

  const handleStartQuiet = useCallback((): void => {
    setCaptureLog((prev) => prev.filter((item) => item.phase !== "quiet"));
    setCapturePhase("quiet");
    const timerId = window.setTimeout((): void => {
      writeRef(quietTimerRef, null);
      setCapturePhase((curr) => (curr === "quiet" ? "idle" : curr));
    }, QUIET_WINDOW_MS);
    writeRef(quietTimerRef, timerId);
  }, []);

  const handleToggleAction = useCallback((): void => {
    flushPendingCapture();
    setCapturePhase((prev) => (prev === "action" ? "idle" : "action"));
  }, [flushPendingCapture]);

  const handleClearCapture = useCallback((): void => {
    writeRef(pendingCaptureRef, []);
    setCaptureLog([]);
    writeRef(seqRef, 0);
    setCapturePhase("idle");
  }, []);

  const handleImportLog = useCallback(
    (entries: readonly CapturedLogEntry[]): void => {
      writeRef(pendingCaptureRef, []);
      const needed = arrLen(entries);
      if (maxCaptureFrames > 0 && needed > maxCaptureFrames) {
        setMaxCaptureFrames(0);
        setCaptureLog(entries);
      } else {
        setCaptureLog(trimCaptureKeepingHead(entries, maxCaptureFrames));
      }
      writeRef(seqRef, needed);
      setCapturePhase("idle");
    },
    [maxCaptureFrames],
  );

  const handleMaxFramesChange = useCallback((nextCap: number): void => {
    setMaxCaptureFrames(nextCap);
    setCaptureLog((prev) => trimCaptureKeepingHead(prev, nextCap));
  }, []);

  const filteredCaptureLog = useMemo(
    (): readonly CapturedLogEntry[] => filterCaptureEntries(captureLog, filterCfg),
    [captureLog, filterCfg],
  );

  return {
    captureLog,
    maxCaptureFrames,
    capturePhase,
    filterCfg,
    filteredCaptureLog,
    setFilterCfg,
    setCapturePhase,
    flushPendingCapture,
    enqueueCapture,
    handleStartQuiet,
    handleToggleAction,
    handleClearCapture,
    handleImportLog,
    handleMaxFramesChange,
  };
}
