import type { ReactElement, ReactNode } from "react";
import { createElement } from "react";

import { getFirstFile, isNumNaN } from "../utils/platform";

export function FieldBox(props: {
  label: string;
  hint?: string;
  children: ReactNode;
}): ReactElement {
  return (
    <div className="field-box">
      <span className="field-label">{props.label}</span>
      {props.children}
      {props.hint !== undefined && props.hint !== "" && (
        <span className="field-hint">{props.hint}</span>
      )}
    </div>
  );
}

export function CheckToggle(props: {
  checked: boolean;
  label: string;
  onToggle: (next: boolean) => void;
}): ReactElement {
  return (
    <label className="check-toggle">
      <input
        type="checkbox"
        checked={props.checked}
        onChange={(evt): void => {
          // ast-grep-ignore: tsx-naming-current
          props.onToggle(evt.currentTarget.checked);
        }}
      />
      <span>{props.label}</span>
    </label>
  );
}

export function RangeInput(props: {
  min: number;
  max: number;
  step: number;
  currVal: number;
  disabled: boolean;
  onValChange: (val: number) => void;
}): ReactElement {
  return (
    <input
      type="range"
      className="range-input"
      min={props.min}
      max={props.max}
      step={props.step}
      disabled={props.disabled}
      // ast-grep-ignore: tsx-naming-value
      value={props.currVal}
      onChange={(evt): void => {
        // ast-grep-ignore: tsx-naming-current, tsx-naming-value
        const parsed = parseFloat(evt.currentTarget.value);
        if (!isNumNaN(parsed)) {
          props.onValChange(parsed);
        }
      }}
    />
  );
}

export function TextInput(props: {
  currVal: string;
  placeholder: string;
  onValChange: (val: string) => void;
}): ReactElement {
  return (
    <input
      type="text"
      className="text-input"
      placeholder={props.placeholder}
      // ast-grep-ignore: tsx-naming-value
      value={props.currVal}
      onChange={(evt): void => {
        // ast-grep-ignore: tsx-naming-current, tsx-naming-value
        props.onValChange(evt.currentTarget.value);
      }}
    />
  );
}

export function TextAreaInput(props: {
  currVal: string;
  rows: number;
  placeholder: string;
  onValChange: (val: string) => void;
}): ReactElement {
  return (
    <textarea
      className="text-area"
      rows={props.rows}
      placeholder={props.placeholder}
      // ast-grep-ignore: tsx-naming-value
      value={props.currVal}
      onChange={(evt): void => {
        // ast-grep-ignore: tsx-naming-current, tsx-naming-value
        props.onValChange(evt.currentTarget.value);
      }}
    />
  );
}

export interface SelectOpt {
  val: string;
  label: string;
}

export function SelectInput(props: {
  currVal: string;
  opts: readonly SelectOpt[];
  onValChange: (val: string) => void;
}): ReactElement {
  return (
    <select
      className="select-input"
      // ast-grep-ignore: tsx-naming-value
      value={props.currVal}
      onChange={(evt): void => {
        // ast-grep-ignore: tsx-naming-current, tsx-naming-value
        props.onValChange(evt.currentTarget.value);
      }}
    >
      {props.opts.map((opt) => (
        // ast-grep-ignore: tsx-naming-value
        <option key={opt.val} value={opt.val}>
          {opt.label}
        </option>
      ))}
    </select>
  );
}

export function ActionBtn(props: {
  className: string;
  label: string;
  title: string;
  bgColor?: string | undefined;
  onClick: () => void;
}): ReactElement {
  const inlineStyle =
    props.bgColor !== undefined
      ? { backgroundColor: props.bgColor, borderColor: props.bgColor }
      : undefined;
  return createElement(
    "button",
    {
      type: "button",
      className: props.className,
      title: props.title,
      style: inlineStyle,
      onClick: props.onClick,
    },
    props.label,
  );
}

export function FilePickBtn(props: {
  accept: string;
  label: string;
  onFile: (file: File) => void;
}): ReactElement {
  return (
    <label className="btn btn-secondary file-label">
      {props.label}
      <input
        type="file"
        accept={props.accept}
        className="file-hidden"
        onChange={(evt): void => {
          // ast-grep-ignore: tsx-naming-current
          const file = getFirstFile(evt.currentTarget.files);
          if (file !== null) {
            props.onFile(file);
          }
        }}
      />
    </label>
  );
}
