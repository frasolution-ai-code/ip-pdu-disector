import type { ReactNode } from 'react';

export interface FieldProps {
  id?: string;
  label: string;
  labelExtra?: ReactNode;
  error?: string | null;
  blurred?: boolean;
  help?: ReactNode;
  wide?: boolean;
  children: ReactNode;
}

/**
 * Label -> error -> control -> help, per the specification. The error is
 * grayish red while the user is still editing and becomes classic red after
 * blur. The wrapper class also highlights the control itself.
 */
export function Field({
  id,
  label,
  labelExtra,
  error,
  blurred = false,
  help,
  wide = false,
  children,
}: FieldProps) {
  const invalid = Boolean(error);
  const toneClass = invalid ? (blurred ? 'field-error' : 'field-error-gray') : '';
  const stateClass = invalid ? (blurred ? ' field--invalid' : ' field--dirty') : '';
  const errorId = id ? `${id}-error` : undefined;

  return (
    <div className={`field${wide ? ' field--wide' : ''}${stateClass}`}>
      <div className="field__label-row">
        <label className="field__label" htmlFor={id}>
          {label}
        </label>
        {labelExtra}
      </div>
      {error ? (
        <p className={`field__error ${toneClass}`} id={errorId} role="alert">
          {error}
        </p>
      ) : null}
      <div className="field__control">{children}</div>
      {help ? <p className="field__help">{help}</p> : null}
    </div>
  );
}

export interface AutoToggleProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: string;
  ariaLabel?: string;
}

/** Small checkbox used to switch a field between automatic and manual. */
export function AutoToggle({
  checked,
  onChange,
  label = 'Auto',
  ariaLabel,
}: AutoToggleProps) {
  return (
    <label className="auto-toggle">
      <input
        type="checkbox"
        checked={checked}
        aria-label={ariaLabel ?? label}
        onChange={(event) => onChange(event.target.checked)}
      />
      {label}
    </label>
  );
}

export interface NumberFieldProps {
  id: string;
  label: string;
  labelExtra?: ReactNode;
  value: string;
  min: number;
  max: number;
  step?: number;
  error?: string | null;
  blurred?: boolean;
  help?: ReactNode;
  wide?: boolean;
  readOnly?: boolean;
  onChange: (value: string) => void;
  onBlur: () => void;
}

export function NumberField({
  id,
  label,
  labelExtra,
  value,
  min,
  max,
  step = 1,
  error = null,
  blurred = false,
  help,
  wide = false,
  readOnly = false,
  onChange,
  onBlur,
}: NumberFieldProps) {
  return (
    <Field
      id={id}
      label={label}
      labelExtra={labelExtra}
      error={error}
      blurred={blurred}
      help={help}
      wide={wide}
    >
      <input
        id={id}
        type="number"
        inputMode="numeric"
        min={min}
        max={max}
        step={step}
        value={value}
        readOnly={readOnly}
        aria-invalid={Boolean(error)}
        aria-describedby={error ? `${id}-error` : undefined}
        onChange={(event) => onChange(event.target.value)}
        onBlur={onBlur}
      />
    </Field>
  );
}
