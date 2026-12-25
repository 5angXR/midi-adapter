import { arrLen, bindMidiInEvt, bindMidiStateChange, clearMidiInEvt } from "../utils/platform";

export interface WebMidiPorts {
  inputs: readonly { id: string; name: string }[];
  outputs: readonly { id: string; name: string }[];
}

export class WebMidiTransport {
  private access: MIDIAccess | null;
  private activeOut: MIDIOutput | null;
  private devInId: string;
  private ctrlInId: string;

  public constructor() {
    this.access = null;
    this.activeOut = null;
    this.devInId = "";
    this.ctrlInId = "";
  }

  public async connect(onPortsChanged: (ports: WebMidiPorts) => void): Promise<WebMidiPorts> {
    if (typeof navigator === "undefined" || typeof navigator.requestMIDIAccess !== "function") {
      throw new Error("WebMIDI API unavailable in this browser");
    }
    const access = await navigator.requestMIDIAccess({ sysex: true });
    this.access = access;
    bindMidiStateChange(access, (): void => {
      onPortsChanged(this.listPorts());
    });
    return this.listPorts();
  }

  public listPorts(): WebMidiPorts {
    if (this.access === null) {
      return { inputs: [], outputs: [] };
    }
    const inputs: { id: string; name: string }[] = [];
    this.access.inputs.forEach((port) => {
      if (port.state !== "disconnected") {
        inputs.push({ id: port.id, name: port.name ?? port.id });
      }
    });
    const outputs: { id: string; name: string }[] = [];
    this.access.outputs.forEach((port) => {
      if (port.state !== "disconnected") {
        outputs.push({ id: port.id, name: port.name ?? port.id });
      }
    });
    return { inputs, outputs };
  }

  public bindPorts(
    devInId: string,
    devOutId: string,
    ctrlInId: string,
    onDevIn: (bytes: Uint8Array) => void,
    onCtrlIn: (bytes: Uint8Array) => void,
  ): void {
    if (this.access === null) {
      throw new Error("WebMIDI not connected");
    }
    this.devInId = devInId;
    this.ctrlInId = ctrlInId;
    this.access.inputs.forEach((port) => {
      clearMidiInEvt(port);
    });
    if (this.devInId !== "") {
      const devPort = this.access.inputs.get(this.devInId);
      if (devPort !== undefined) {
        bindMidiInEvt(devPort, onDevIn);
      }
    }
    if (this.ctrlInId !== "" && this.ctrlInId !== this.devInId) {
      const ctrlPort = this.access.inputs.get(this.ctrlInId);
      if (ctrlPort !== undefined) {
        bindMidiInEvt(ctrlPort, onCtrlIn);
      }
    }
    this.activeOut = devOutId !== "" ? (this.access.outputs.get(devOutId) ?? null) : null;
  }

  public hasActiveOut(): boolean {
    return this.activeOut !== null;
  }

  public send(bytes: Uint8Array): void {
    if (this.activeOut === null || arrLen(Array.from(bytes)) === 0) {
      return;
    }
    this.activeOut.send(bytes);
  }
}
