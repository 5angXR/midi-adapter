import { arrLen, bindMidiInEvt, clearMidiInEvt } from "../utils/platform";

export interface WebMidiPorts {
  inputs: readonly { id: string; name: string }[];
  outputs: readonly { id: string; name: string }[];
}

export class WebMidiTransport {
  private access: MIDIAccess | null;
  private activeOut: MIDIOutput | null;

  public constructor() {
    this.access = null;
    this.activeOut = null;
  }

  public async connect(): Promise<WebMidiPorts> {
    if (typeof navigator === "undefined" || typeof navigator.requestMIDIAccess !== "function") {
      throw new Error("WebMIDI API unavailable in this browser");
    }
    this.access = await navigator.requestMIDIAccess({ sysex: true });
    return this.listPorts();
  }

  public listPorts(): WebMidiPorts {
    if (this.access === null) {
      return { inputs: [], outputs: [] };
    }
    const inputs: { id: string; name: string }[] = [];
    this.access.inputs.forEach((port) => {
      inputs.push({ id: port.id, name: port.name ?? port.id });
    });
    const outputs: { id: string; name: string }[] = [];
    this.access.outputs.forEach((port) => {
      outputs.push({ id: port.id, name: port.name ?? port.id });
    });
    return { inputs, outputs };
  }

  public bindPorts(inId: string, outId: string, onInbound: (bytes: Uint8Array) => void): void {
    if (this.access === null) {
      throw new Error("WebMIDI not connected");
    }
    this.access.inputs.forEach((port) => {
      clearMidiInEvt(port);
    });
    const inPort = this.access.inputs.get(inId);
    if (inPort !== undefined) {
      bindMidiInEvt(inPort, onInbound);
    }
    this.activeOut = this.access.outputs.get(outId) ?? null;
  }

  public send(bytes: Uint8Array): void {
    if (this.activeOut === null || arrLen(Array.from(bytes)) === 0) {
      return;
    }
    this.activeOut.send(bytes);
  }
}
